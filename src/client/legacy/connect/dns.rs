
//!
 //! DNS Resolution used by the `HttpConnector`.
//!
//! This module contains:
//!
//! - A [`GaiResolver`] that is the default resolver for the `HttpConnector`.
//! - The `Name` type used as an argument to custom resolvers.
//!
//! # Resolvers are `Services`
//!
//! A resolver is a `Service<Name, Response = impl Iterator<Item = SocketAddr>>`.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::task::{self, Poll};
use std::vec;

use tower_service::Service;

#[cfg(not(all(target_os = "wasi", target_env = "p3")))]
use std::net::ToSocketAddrs;
#[cfg(not(all(target_os = "wasi", target_env = "p3")))]
use tokio::task::JoinHandle;

#[cfg(all(
    not(target_os = "fuchsia"),
    any(
        not(all(target_family = "wasm", target_os = "unknown")),
        all(target_os = "wasi", any(target_env = "p2", target_env = "p3"))
    )
))]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

#[cfg(all(
    not(target_os = "fuchsia"),
    any(
        not(all(target_family = "wasm", target_os = "unknown")),
        all(target_os = "wasi", any(target_env = "p2", target_env = "p3"))
    )
))]
pub(super) use self::sealed::Resolve;

/// A domain name to resolve into IP addresses.
#[derive(Clone, Hash, Eq, PartialEq)]
pub struct Name {
    host: Box<str>,
}

/// A resolver using blocking `getaddrinfo` calls in a threadpool.
#[derive(Clone)]
pub struct GaiResolver {
    _priv: (),
}

/// An iterator of IP addresses returned from the resolver.
pub struct GaiAddrs {
    inner: SocketAddrs,
}

/// A future to resolve a name returned by `GaiResolver`.
pub struct GaiFuture {
    #[cfg(not(all(target_os = "wasi", target_env = "p3")))]
    inner: JoinHandle<Result<SocketAddrs, io::Error>>,

    #[cfg(all(target_os = "wasi", target_env = "p3"))]
    inner: Pin<
        Box<
            dyn Future<Output = Result<SocketAddrs, io::Error>> + Send,
        >,
    >,
}

impl Name {
    pub(super) fn new(host: Box<str>) -> Name {
        Name { host }
    }

    /// View the hostname as a string slice.
    pub fn as_str(&self) -> &str {
        &self.host
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.host, f)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.host, f)
    }
}

impl FromStr for Name {
    type Err = InvalidNameError;

    fn from_str(host: &str) -> Result<Self, Self::Err> {
        Ok(Name::new(host.into()))
    }
}

/// Error indicating a given string was not a valid domain name.
#[derive(Debug)]
pub struct InvalidNameError(());

impl fmt::Display for InvalidNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Not a valid domain name")
    }
}

impl Error for InvalidNameError {}

impl GaiResolver {
    /// Construct a new `GaiResolver`.
    pub fn new() -> Self {
        GaiResolver { _priv: () }
    }
}

impl Default for GaiResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl Service<Name> for GaiResolver {
    type Response = GaiAddrs;
    type Error = io::Error;
    type Future = GaiFuture;

    fn poll_ready(
        &mut self,
        _cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        // Native platforms and WASIp2.
        #[cfg(not(all(target_os = "wasi", target_env = "p3")))]
        {
            let blocking = tokio::task::spawn_blocking(move || {
                (&*name.host, 0)
                    .to_socket_addrs()
                    .map(|i| SocketAddrs { iter: i })
            });

            GaiFuture { inner: blocking }
        }

        // WASIp3: native asynchronous DNS resolution.
        #[cfg(all(target_os = "wasi", target_env = "p3"))]
        {
            let host = name.host.to_string();

            let future = async move {
                use wasip3::sockets::ip_name_lookup::resolve_addresses;

                let addresses = resolve_addresses(host)
                    .await
                    .map_err(|err| {
                        io::Error::new(
                            io::ErrorKind::Other,
                            err.to_string(),
                        )
                    })?;

                let addresses = addresses
                    .into_iter()
                    .map(|address| {
                        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

                        match address {
                            wasip3::sockets::types::IpAddress::Ipv4(
                                (a, b, c, d),
                            ) => {
                                SocketAddr::new(
                                    IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
                                    0,
                                )
                            }

                            wasip3::sockets::types::IpAddress::Ipv6(
                                (a, b, c, d, e, f, g, h),
                            ) => {
                                SocketAddr::new(
                                    IpAddr::V6(Ipv6Addr::new(
                                        a, b, c, d, e, f, g, h,
                                    )),
                                    0,
                                )
                            }
                        }
                    })
                    .collect();

                Ok(SocketAddrs::new(addresses))
            };

            GaiFuture {
                inner: Box::pin(future),
            }
        }
    }
}

impl fmt::Debug for GaiResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad("GaiResolver")
    }
}

impl Future for GaiFuture {
    type Output = Result<GaiAddrs, io::Error>;

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> Poll<Self::Output> {
        // Native platforms and WASIp2.
        #[cfg(not(all(target_os = "wasi", target_env = "p3")))]
        {
            Pin::new(&mut self.inner)
                .poll(cx)
                .map(|res| match res {
                    Ok(Ok(addrs)) => {
                        Ok(GaiAddrs { inner: addrs })
                    }
                    Ok(Err(err)) => Err(err),
                    Err(join_err) => {
                        if join_err.is_cancelled() {
                            Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                join_err,
                            ))
                        } else {
                            panic!(
                                "gai background task failed: {join_err:?}"
                            )
                        }
                    }
                })
        }

        // WASIp3.
        #[cfg(all(target_os = "wasi", target_env = "p3"))]
        {
            self.inner
                .as_mut()
                .poll(cx)
                .map(|result| {
                    result.map(|addrs| GaiAddrs {
                        inner: addrs,
                    })
                })
        }
    }
}

impl fmt::Debug for GaiFuture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad("GaiFuture")
    }
}

// Abort native background tasks when the future is dropped.
// WASIp3 cancellation is handled by dropping its future.
#[cfg(not(all(target_os = "wasi", target_env = "p3")))]
impl Drop for GaiFuture {
    fn drop(&mut self) {
        self.inner.abort();
    }
}

impl Iterator for GaiAddrs {
    type Item = SocketAddr;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }
}

impl fmt::Debug for GaiAddrs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad("GaiAddrs")
    }
}

pub(super) struct SocketAddrs {
    iter: vec::IntoIter<SocketAddr>,
}

#[cfg(all(
    not(target_os = "fuchsia"),
    any(
        not(all(target_family = "wasm", target_os = "unknown")),
        all(target_os = "wasi", any(target_env = "p2", target_env = "p3"))
    )
))]
impl SocketAddrs {
    pub(super) fn new(addrs: Vec<SocketAddr>) -> Self {
        SocketAddrs {
            iter: addrs.into_iter(),
        }
    }

    pub(super) fn try_parse(
        host: &str,
        port: u16,
    ) -> Option<SocketAddrs> {
        if let Ok(addr) = host.parse::<Ipv4Addr>() {
            let addr = SocketAddrV4::new(addr, port);

            return Some(SocketAddrs {
                iter: vec![SocketAddr::V4(addr)].into_iter(),
            });
        }

        if let Ok(addr) = host.parse::<Ipv6Addr>() {
            let addr = SocketAddrV6::new(addr, port, 0, 0);

            return Some(SocketAddrs {
                iter: vec![SocketAddr::V6(addr)].into_iter(),
            });
        }

        None
    }

    #[inline]
    fn filter(
        self,
        predicate: impl FnMut(&SocketAddr) -> bool,
    ) -> SocketAddrs {
        SocketAddrs::new(
            self.iter.filter(predicate).collect(),
        )
    }

    pub(super) fn filter_by_local_address(
        self,
        local_addr_ipv4: Option<Ipv4Addr>,
        local_addr_ipv6: Option<Ipv6Addr>,
    ) -> SocketAddrs {
        match (local_addr_ipv4, local_addr_ipv6) {
            (Some(_), None) => self.filter(SocketAddr::is_ipv4),
            (None, Some(_)) => self.filter(SocketAddr::is_ipv6),
            _ => self,
        }
    }

    pub(super) fn split_by_preference(
        self,
        local_addr_ipv4: Option<Ipv4Addr>,
        local_addr_ipv6: Option<Ipv6Addr>,
    ) -> (SocketAddrs, SocketAddrs) {
        match (local_addr_ipv4, local_addr_ipv6) {
            (Some(_), None) | (None, Some(_)) => (
                self.filter_by_local_address(
                    local_addr_ipv4,
                    local_addr_ipv6,
                ),
                SocketAddrs::new(vec![]),
            ),

            _ => {
                let preferring_v6 = self
                    .iter
                    .as_slice()
                    .first()
                    .map(SocketAddr::is_ipv6)
                    .unwrap_or(false);

                let (preferred, fallback) = self
                    .iter
                    .partition::<Vec<_>, _>(
                        |addr| addr.is_ipv6() == preferring_v6,
                    );

                (
                    SocketAddrs::new(preferred),
                    SocketAddrs::new(fallback),
                )
            }
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.iter.as_slice().is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.iter.as_slice().len()
    }

    /// Create an interleaved address iterator per RFC 8305.
    pub(super) fn interleave_by_family(
        self,
        first_family_count: usize,
    ) -> InterleavedAddrs {
        InterleavedAddrs::new(self, first_family_count)
    }
}

/// Iterator over addresses interleaved by family per RFC 8305.
#[cfg(all(
    not(target_os = "fuchsia"),
    any(
        not(all(target_family = "wasm", target_os = "unknown")),
        all(target_os = "wasi", any(target_env = "p2", target_env = "p3"))
    )
))]
pub(super) struct InterleavedAddrs {
    inner: vec::IntoIter<SocketAddr>,
}

#[cfg(all(
    not(target_os = "fuchsia"),
    any(
        not(all(target_family = "wasm", target_os = "unknown")),
        all(target_os = "wasi", any(target_env = "p2", target_env = "p3"))
    )
))]
impl InterleavedAddrs {
    fn new(
        addrs: SocketAddrs,
        first_family_count: usize,
    ) -> Self {
        let addrs: Vec<_> = addrs.iter.collect();

        if addrs.is_empty() {
            return InterleavedAddrs {
                inner: Vec::new().into_iter(),
            };
        }

        let prefer_ipv6 = addrs[0].is_ipv6();

        let (mut preferred, fallback): (Vec<_>, Vec<_>) =
            if prefer_ipv6 {
                addrs.into_iter().partition(|a| a.is_ipv6())
            } else {
                addrs.into_iter().partition(|a| a.is_ipv4())
            };

        let mut result =
            Vec::with_capacity(preferred.len() + fallback.len());

        let take_count =
            first_family_count.min(preferred.len());

        result.extend(preferred.drain(..take_count));

        let mut pref_iter = preferred.into_iter();
        let mut fall_iter = fallback.into_iter();

        loop {
            match (fall_iter.next(), pref_iter.next()) {
                (Some(f), Some(p)) => {
                    result.push(f);
                    result.push(p);
                }
                (Some(f), None) => result.push(f),
                (None, Some(p)) => result.push(p),
                (None, None) => break,
            }
        }

        InterleavedAddrs {
            inner: result.into_iter(),
        }
    }
}

#[cfg(all(
    not(target_os = "fuchsia"),
    any(
        not(all(target_family = "wasm", target_os = "unknown")),
        all(target_os = "wasi", any(target_env = "p2", target_env = "p3"))
    )
))]
impl Iterator for InterleavedAddrs {
    type Item = SocketAddr;

    #[inline]
    fn next(&mut self) -> Option<SocketAddr> {
        self.inner.next()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

#[cfg(all(
    not(target_os = "fuchsia"),
    any(
        not(all(target_family = "wasm", target_os = "unknown")),
        all(target_os = "wasi", any(target_env = "p2", target_env = "p3"))
    )
))]
impl ExactSizeIterator for InterleavedAddrs {
    #[inline]
    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl Iterator for SocketAddrs {
    type Item = SocketAddr;

    #[inline]
    fn next(&mut self) -> Option<SocketAddr> {
        self.iter.next()
    }
}

#[cfg(all(
    not(target_os = "fuchsia"),
    any(
        not(all(target_family = "wasm", target_os = "unknown")),
        all(target_os = "wasi", any(target_env = "p2", target_env = "p3"))
    )
))]
mod sealed {
    use std::task::{self, Poll};

    use super::{Name, SocketAddr};
    use tower_service::Service;

    pub trait Resolve {
        type Addrs: Iterator<Item = SocketAddr>;
        type Error: Into<Box<dyn std::error::Error + Send + Sync>>;
        type Future: Future<Output = Result<Self::Addrs, Self::Error>>;

        fn poll_ready(
            &mut self,
            cx: &mut task::Context<'_>,
        ) -> Poll<Result<(), Self::Error>>;

        fn resolve(&mut self, name: Name) -> Self::Future;
    }

    impl<S> Resolve for S
    where
        S: Service<Name>,
        S::Response: Iterator<Item = SocketAddr>,
        S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        type Addrs = S::Response;
        type Error = S::Error;
        type Future = S::Future;

        fn poll_ready(
            &mut self,
            cx: &mut task::Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Service::poll_ready(self, cx)
        }

        fn resolve(&mut self, name: Name) -> Self::Future {
            Service::call(self, name)
        }
    }
}

#[cfg(all(
    not(target_os = "fuchsia"),
    any(
        not(all(target_family = "wasm", target_os = "unknown")),
        all(target_os = "wasi", any(target_env = "p2", target_env = "p3"))
    )
))]
pub(super) async fn resolve<R>(
    resolver: &mut R,
    name: Name,
) -> Result<R::Addrs, R::Error>
where
    R: Resolve,
{
    std::future::poll_fn(|cx| resolver.poll_ready(cx)).await?;
    resolver.resolve(name).await
}
 
