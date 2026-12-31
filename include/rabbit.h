#ifndef RABBIT_H
#define RABBIT_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Opaque handle representing a running TUN engine instance.
typedef struct RabbitTun RabbitTun;

/// Log severity level matching Rust `log::LevelFilter`.
typedef enum RabbitLogLevel {
    RABBIT_LOG_OFF = 0,
    RABBIT_LOG_ERROR = 1,
    RABBIT_LOG_WARN = 2,
    RABBIT_LOG_INFO = 3,
    RABBIT_LOG_DEBUG = 4,
    RABBIT_LOG_TRACE = 5,
} RabbitLogLevel;

/// Asynchronous log callback invoked from Rust threads.
///
/// - `context`: opaque user pointer registered via `rabbit_set_logger`.
/// - `level`: record severity (`RABBIT_LOG_ERROR .. RABBIT_LOG_TRACE`).
/// - `message`: UTF-8 NUL-terminated single-line log string valid only during the call.
///
/// The callback must not call `rabbit_set_logger()` or otherwise re-enter Rabbit logging from
/// inside the callback: the logger holds a read lock while invoking it, so re-entry would wait on
/// itself and deadlock. `context` must remain valid and thread-safe until the logger is replaced
/// or cleared; `rabbit_set_logger()` waits for in-flight callbacks before returning.
typedef void (*RabbitLogCallback)(
    void *context,
    RabbitLogLevel level,
    const char *message
);

/// Startup configuration descriptor for `rabbit_tun_start`.
///
/// Zero-initialize (`RabbitTunOptions opts = {0}` in C, `RabbitTunOptions()` in Swift) so optional
/// fields default cleanly.
typedef struct RabbitTunOptions {
    /// Required file descriptor (`utun` fd or `socketpair`), always consumed by `rabbit_tun_start`
    /// when `options != NULL && tun_fd >= 0` (closed on failure or when `rabbit_tun_stop` finishes).
    int tun_fd;
    /// `true` for raw Darwin `utun` 4-byte AF header framing; `false` for bare L3 IP packets.
    bool af_header;
    /// Optional interface MTU override (`0` uses `[tun].mtu` from `config_path`; `>= 1280` if set).
    uint16_t mtu;
    /// Optional async worker thread count (`0` uses platform default: `2` on iOS, `4` elsewhere,
    /// capped to available CPU cores; initialized once per process).
    uint16_t workers;
    /// Required UTF-8 NUL-terminated path to the TOML config file. Its parent directory is used
    /// as `base_dir` for resolving relative `geoip_db`, `asn_db`, `fake_ip_snapshot`, and rule sets.
    /// Note: `.mmdb` files are memory-mapped read-only (`mmap`); update them via temp-file + atomic
    /// `rename`, never by truncating/overwriting in place while running.
    const char *config_path;
} RabbitTunOptions;

/// Physical outbound network state reported by `NWPathMonitor`.
typedef struct RabbitNetwork {
    /// Physical outbound interface index (`0` clears interface binding).
    uint32_t ifindex;
    /// Whether the active physical path has usable IPv6 outbound connectivity.
    bool has_ipv6;
    /// Optional comma-separated IPv4/IPv6 upstream DNS server addresses; may be `NULL`.
    const char *dns_servers;
} RabbitNetwork;

/// Returns the last error message recorded on the calling thread, or `NULL` if the most recent
/// fallible call succeeded. The returned pointer remains valid until the next `rabbit_*` call on
/// the same thread and must NOT be freed by the caller.
const char *rabbit_last_error(void);

/// Installs or updates the process-wide Rust log callback, opaque user context, and maximum level.
/// Passing `callback = NULL` or `max_level = RABBIT_LOG_OFF` disables logging.
///
/// Replacing or clearing the logger waits for in-flight callbacks to finish, so the caller may
/// free the old `context` once this function returns. This function must not be called from
/// inside `RabbitLogCallback`; callbacks must not re-enter Rabbit logging (doing so can deadlock).
void rabbit_set_logger(
    RabbitLogLevel max_level,
    RabbitLogCallback callback,
    void *context
);

/// Starts the TUN engine according to `options`.
///
/// Returns a non-null handle on success, or `NULL` on failure (query `rabbit_last_error()`).
RabbitTun *rabbit_tun_start(const RabbitTunOptions *options);

/// Updates physical outbound network state. Passing `network = NULL` clears interface binding,
/// dynamic upstream DNS servers, and IPv6 availability.
///
/// The caller must serialize this call with `rabbit_tun_stop`: it must not be called concurrently
/// with `rabbit_tun_stop`, and `tun` must not be used after `rabbit_tun_stop` starts or returns.
void rabbit_tun_update_network(RabbitTun *tun, const RabbitNetwork *network);

/// Requests graceful shutdown, waits for the worker thread to flush `FakeIpPool` and close
/// `tun_fd`, and frees `tun`. Passing `NULL` is a no-op.
///
/// The caller must serialize this call with `rabbit_tun_update_network`; `tun` is invalid after
/// this call starts.
void rabbit_tun_stop(RabbitTun *tun);

#ifdef __cplusplus
}
#endif

#endif /* RABBIT_H */
