/// The name of this Mac as System Settings > General > Sharing shows it
/// (`NSHost.currentHost.localizedName`). Core keeps it as this device's name. "Mac" when macOS
/// gives none.
// `NSHost` is deprecated in favour of the Network framework, which has no call for the
// computer name.
#[allow(deprecated)]
pub fn device_name() -> String {
    objc2_foundation::NSHost::currentHost()
        .localizedName()
        .map(|name| name.to_string())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "Mac".to_owned())
}
