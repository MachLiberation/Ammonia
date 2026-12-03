<p align="center">
  <img src="docs/icons/ammonia-readme.png" width="128" height="128" alt="Ammonia Injector">
</p>

<p align="center"><b>Ammonia Injector</b> — macOS tweak loader with sticky live Safe Mode</p>

Ammonia is a modern macOS extension/tweak loader, enabling modifications on Mac systems. SIP must be disabled. 

# Quick Install
- Turn off SIP
- Install PKG https://github.com/MachLiberation/Ammonia/releases/tag/v1.6.3
- Enable arm64e ABI
  - sudo nvram boot-args=-arm64e_preview_abi
- Reboot.

# From source (Build a pkg)
`sh setup_frida.sh && sh compile.sh && sh package.sh`


# Developing Tweaks for Ammonia

Ammonia simply loads dynamic libraries at runtime. This allows developers to write and inject functionality directly into the runtime environment with minimal setup.

You must compile for both `arm64` & `arm64e` architectures. (And optionally x86_64 if Rosetta support is desired)

## Example (using clang or Makefile):

clang -arch arm64 -arch arm64e -dynamiclib -o YourTweak.dylib YourTweak.m

## Entry Points

Ammonia will automatically invoke your entrypoint function when the tweak is loaded. You can use any of the following styles:

### 1. Objective-C +load

If you’re writing Objective-C code:
```objc
@implementation YourTweak
+ (void)load {
    NSLog(@"[!] YourTweak loaded!");
    // Your initialization logic here
}
@end
```
### 2. C Constructor

For plain C/C++ tweaks, mark a function with `__attribute__((constructor))`:
```c
__attribute__((constructor))
static void init_tweak(void) {
    printf("[!] Tweak constructor called!\n");
    // Initialization code here
}
```
### 3. Ammonia-Specific Entry Function

Ammonia can also call a function named `void LoadFunction(void *gum_interceptor);`. This is called directly after your tweak gets loaded into runtime.

This acts similarly to a main() for your tweak. Make sure this symbol is exported.

Example:
```c
void LoadFunction(void *gum_interceptor) {
    printf("[!] LoadFunction called with gum interceptor %p\n", gum_interceptor);
}
```

### 4. Allowlisting and Blacklisting

Ammonia respects two separate types of capability allow/blacklists. Per-tweak level, and global.

Global allowlists should be placed in the core folder and be named 'ammonia_global.allowlist'. The usage of this global list has a few benefits. The first, by listing WindowServer, WindowServer tweaking is possible. The second, you can override the Darwin PRIO role check if needed by prefixing an executable name with BypassPrio=, for example: BypassPrio=QuickLookUIHelper. Otherwise, the usage of a global allowlist means that all tweaks will be whitelisted to inject to the listed processes.

Global blacklists function much like local per-tweak blacklists, and are named 'ammonia_global.blacklist'. The entries in this file (as well as the allowlist) are inherited by the per-tweak lists automatically by the injection system. You may also use a single '*' character in any global or local blacklist to blacklist all applications by default, in which case only those in the global or tweak allowlist will be injected with tweak libraries.

### 5. Checking the Ammonia version

The version comes from the git tag at build time (`version.sh`) and can be read three ways:

```sh
cat /private/var/ammonia/core/VERSION          # e.g. 1.6.4
pkgutil --pkg-info net.bedtime.ammonia         # version: 1.6.4
```

In-process, `libopener.dylib` exports the version, so a tweak can check it with `dlsym`:
```c
#include <dlfcn.h>
const char *v = dlsym(RTLD_DEFAULT, "AmmoniaVersionString");        // "1.6.4", or NULL before 1.6.4
const uint32_t *n = dlsym(RTLD_DEFAULT, "AmmoniaVersionNumber");    // (major << 16) | (minor << 8) | patch
if (n && *n >= 0x010604) { /* ... */ }
```
A missing symbol or file means a release from before these markers existed.

## Support Ammonia
[![Ko-fi](https://img.shields.io/badge/Ko--fi-F16061?style=for-the-badge&logo=ko-fi&logoColor=white)](https://ko-fi.com/corebedtime)

# Safe Mode

Sticky live quarantine (Substrate-style). A critical-host crash arms `/private/var/ammonia/core/.safemode.pending`; the next spawn promotes it to sticky `.safemode`, which skips tweak injection into GUI / critical hosts. `Ammonia Injector.app` (LaunchAgent) shows Exit / Reveal Tweaks after login.

**FileVault:** with FileVault on, Ammonia starts after first login. If WindowServer is allowlisted, the first boot-time WindowServer kill can bounce you to login once — Safe Mode does not change that.

```sh
sudo touch /private/var/ammonia/core/.safemode          # enter
sudo rm -f /private/var/ammonia/core/.safemode*         # exit
# or: .../gui/Ammonia\ Injector.app/Contents/MacOS/Ammonia\ Injector --exit

# Fully disable Safe Mode (Salty): no crash arming, no sticky quarantine,
# no Injector alert, and skip launchd infection. Useful when debugging Dock
# etc. — SIGTRAP/SIGSTOP from a debugger would otherwise sticky-quarantine.
sudo touch /private/var/ammonia/core/.safemode.disable
sudo rm -f /private/var/ammonia/core/.safemode.disable  # re-enable Safe Mode
```

Optional host list: `/private/var/ammonia/core/ammonia_safemode.hosts` (one basename per line).
