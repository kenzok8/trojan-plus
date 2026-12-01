#pragma once

#include "core/log.h"
#include "core/utils.h"
#include "proto/padding.h"
#include "proto/trojanrequest.h"
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <vector>

// Process-wide capability memory; session state itself stays on its event loop.
class ClientPadding {
    static std::map<std::string, bool>& capabilities() {
        static std::map<std::string, bool> memo;
        return memo;
    }
    static std::mutex& mutex() {
        static std::mutex lock;
        return lock;
    }
    std::string key;
    std::string header;
    std::string replay;
    static constexpr size_t replay_limit = 64 * 1024;
    bool retryable{true};
    s2::Encoder encoder;
    s2::Decoder decoder;
    bool active{false};
    bool retried{false};
    bool received_data{false};

    void remember(bool supported) {
        std::lock_guard<std::mutex> lock(mutex());
        auto& memo = capabilities();
        auto it = memo.find(key);
        if (it == memo.end() || it->second != supported) {
            memo[key] = supported;
            Log::log_with_date_time("S2 capability " + key + (supported ? " padded" : " legacy"), Log::INFO);
        }
    }

  public:
    bool enabled() const { return active; }
    void begin(const std::string& host, uint16_t port, bool enable, uint32_t budget, uint32_t flush_limit = 8) {
        // Fork has no format_host_port (upstream utils); inline host:port.
        key = host + ":" + std::to_string(port);
        std::lock_guard<std::mutex> lock(mutex());
        auto it = capabilities().find(key);
        active = enable && !retried && (it == capabilities().end() || it->second);
        encoder = s2::Encoder(budget, flush_limit);
        decoder = s2::Decoder();
    }
    bool encode(std::string_view data, bool request, std::vector<std::string>& flushes) {
        std::string prefix;
        if (request && active) {
            TrojanRequest req;
            const int length = req.parse(data);
            if (length <= 0 || req.command != TrojanRequest::CONNECT) return false;
            // Fork quirk: TrojanRequest::parse returns data.length(), not the
            // header length (upstream returns header_len). The header length
            // is recovered from req.payload, which parse leaves pointing at
            // the bytes after the trailing CRLF of the request header.
            const size_t header_len = data.size() - req.payload.size();
            header.assign(data.data(), header_len);
            prefix = header;
            prefix[prefix.find("\r\n") + 2] = TrojanRequest::CONNECT_PADDED;
            data.remove_prefix(header_len);
        }
        if (!active) {
            flushes.emplace_back(data.data(), data.size());
            return true;
        }
        if (!decoder.saw_data() && !received_data && retryable && !data.empty()) {
            if (data.size() > replay_limit - replay.size()) {
                std::string().swap(replay);
                retryable = false;
                Log::log_with_date_time("S2 replay cap reached (64 KiB); legacy retry disabled for " + key, Log::INFO);
            } else {
                replay.append(data.data(), data.size());
            }
        }
        auto result = encoder.encode(data, {prefix.data(), prefix.size()});
        if (!result.success) return false;
        flushes = std::move(result.flushes);
        return true;
    }
    bool decode(std::string_view data, std::string& plain) {
        if (!active) {
            plain.assign(data.data(), data.size());
            return true;
        }
        auto result = decoder.decode(data);
        if (decoder.saw_data() || (result.success && !result.data.empty())) {
            received_data = true;
            std::string().swap(replay);
            header.clear();
            if (result.success) remember(true);
        }
        if (!result.success) return false;
        plain = std::move(result.data);
        return true;
    }
    bool fallback(std::string& request) {
        if (!active || retried || decoder.saw_data() || received_data) return false;
        remember(false);
        active = false;
        retried = true;
        if (!retryable) return false;
        try {
            request = std::move(header);
            request.append(replay);
        } catch (const std::bad_alloc&) {
            return false;
        }
        std::string().swap(replay);
        return true;
    }
};

// Keep each padding flush as its own write and retain all buffers until completion.
//
// Fork write path (there is no upstream OutboundTransport abstraction here):
// the caller owns an SSLSocket and writes through the service's
// SendingDataAllocator, exactly as ClientSession::out_async_write does.
// `write_one(data, done)` must start one async write of `data` and invoke
// `done(ec, bytes)` on completion; the flush strings stay alive in this
// helper until the whole sequence finishes, so `data` is valid until `done`.
template <typename WriteOne>
inline void client_padding_write(WriteOne&& write_one, std::vector<std::string> flushes,
                                 std::function<void(boost::system::error_code, std::size_t)> handler) {
    struct Write : std::enable_shared_from_this<Write> {
        std::decay_t<WriteOne> write_one;
        std::vector<std::string> flushes;
        std::function<void(boost::system::error_code, std::size_t)> handler;
        size_t next{0};
        size_t sent{0};
        // A lambda closure has no default constructor, so Write must be
        // constructed with its write_one callable.
        explicit Write(WriteOne&& w) : write_one(std::forward<WriteOne>(w)) {}
        void run() {
            if (next == flushes.size()) {
                handler({}, sent);
                return;
            }
            auto self = this->shared_from_this();
            const std::string& flush = flushes[next++];
            write_one(std::string_view(flush), [self](boost::system::error_code ec, size_t length) {
                self->sent += length;
                if (ec) self->handler(ec, self->sent);
                else self->run();
            });
        }
    };
    auto write = std::make_shared<Write>(std::forward<WriteOne>(write_one));
    write->flushes = std::move(flushes);
    write->handler = std::move(handler);
    write->run();
}

// Fork concrete overload: write each flush with
// boost::asio::async_write(out_socket, allocator-allocated buffer, ...),
// mirroring ClientSession::out_async_write. Call as:
//   client_padding_write(out_socket, get_service()->get_sending_data_allocator(),
//                        std::move(flushes), handler);
inline void client_padding_write(SSLSocket& out_socket, SendingDataAllocator& allocator,
                                 std::vector<std::string> flushes,
                                 std::function<void(boost::system::error_code, std::size_t)> handler) {
    client_padding_write(
      [&out_socket, &allocator](std::string_view data,
                                std::function<void(boost::system::error_code, std::size_t)> done) {
          auto data_copy = allocator.allocate(data);
          boost::asio::async_write(
            out_socket, data_copy->data(),
            [&allocator, data_copy, done = std::move(done)](const boost::system::error_code& ec, std::size_t length) mutable {
                allocator.free(data_copy);
                done(ec, length);
            });
      },
      std::move(flushes), std::move(handler));
}
