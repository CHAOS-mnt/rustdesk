use base::{config::keys, relay_proxy::connect_relay_tcp_with_raw};
use hbb_common::{config::Config, ResultType, Stream};

async fn get_relay_proxy_raw(sync: bool) -> String {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = sync;
        Config::get_option(keys::OPTION_RELAY_PROXY)
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        if sync {
            Config::get_option(keys::OPTION_RELAY_PROXY)
        } else {
            crate::ipc::get_option_async(keys::OPTION_RELAY_PROXY).await
        }
    }
}

pub(crate) async fn connect_relay_tcp(
    relay_server: String,
    ipv4: bool,
    ms_timeout: u64,
    sync: bool,
) -> ResultType<Stream> {
    let raw_proxy = get_relay_proxy_raw(sync).await;
    connect_relay_tcp_with_raw(relay_server, ipv4, ms_timeout, &raw_proxy).await
}
