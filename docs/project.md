The goal is to make p2p password manager.

There should be a concept of "Vaults", which user can share between different devices, like Pearpass does.

Required features:

* desktop app (Mac first, Linux and Windoes - later)
* mobile app (iOS at first, then - Android)
* browser extension (Chrome) -  It can simply connect to the desktop app, but in this case there snould be a way to specify - which browser has access to which vaults
  

* User should remember master password to unlock the app
* Unlock by biometrics (both desktop and mobiles)
* Autofill on mobiles (like bitwarden does)
* There should be ability to connect multiple browsers.
* Preferably, no relays should be required
* Integration with ssh-agent - with ssh keys
* Nice design

Generic guidelines:
* It should be relatively simple to replace p2p library - try to use the abstractions
* keep the architecture and code as simple as possible - NO OVERENGINEERING


References:

* Pearpass: https://github.com/tetherto/pearpass-app-desktop
* Bitwarden

Tech stack:
* Rust
* Slint (ADR 0025 replaced Tauri 2.0)
