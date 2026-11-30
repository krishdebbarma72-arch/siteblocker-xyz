Site Blocker - DNS-level website blocker for Android

BUILD
1. Install Android Studio.
2. File > Open > select the SiteBlocker folder. Accept any Gradle/plugin prompts and let it sync.
3. Plug in your phone (USB debugging on) and press Run, or Build > Build APK(s)
   and copy app/build/outputs/apk/debug/app-debug.apk to your phone.

USE
- Open app, optionally enter lock hours, tap "Start blocking", accept the VPN prompt.
- To change the list, edit app/src/main/res/raw/blocklist.txt (one domain per line) and rebuild.

IMPORTANT PHONE SETTINGS
- Settings > Network > Private DNS: set to Off/Automatic.
- Chrome > Settings > Privacy > Use secure DNS: turn off.
Otherwise these bypass the blocker.
