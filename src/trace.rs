macro_rules! trace {
    ($($t:tt)+) => {
        {
            #[cfg(feature = "tracing")]
            ::tracing::trace!($($t)+);
        }
    };
}

macro_rules! debug {
    ($($t:tt)+) => {
        {
            #[cfg(feature = "tracing")]
            ::tracing::debug!($($t)+);
        }
    };
}

macro_rules! warn {
    ($($t:tt)+) => {
        {
            #[cfg(feature = "tracing")]
            ::tracing::warn!($($t)+);
        }
    };
}
