#![forbid(unsafe_code)]
#![allow(clippy::print_stderr)]

use hostile_target::{BASE_DOMAIN, DNS_ADDR, HTTP_ADDR};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let fixture = hostile_target::start(HTTP_ADDR, DNS_ADDR).await?;
    eprintln!(
        "hostile-target: http://{} dns://{} zone {BASE_DOMAIN}",
        fixture.http, fixture.dns
    );
    eprintln!(
        "try: findjector scan http://www.{BASE_DOMAIN}:{} --resolver {} --allow-private --no-passive",
        fixture.http.port(),
        fixture.dns
    );
    tokio::signal::ctrl_c().await
}
