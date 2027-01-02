## Summary
<!-- Briefly describe what changed and why. -->

## Verification Checklist
- [ ] `npm test` and `npm run verify` pass 100%
- [ ] Zero runtime/dev dependencies (`"dependencies": {}`)
- [ ] Strict `127.0.0.1` loopback + user-invoked `https://boobyte.com/api/v1/news` boundary preserved
- [ ] Pure `#000000` OLED + `#FF4F17` Signal Orange webview standard and strict nonce CSP preserved (zero inline handlers/styles, zero `#080C14` bento)
- [ ] Zero raw secrets and zero em/en dashes (`U+2014` / `U+2013`) across all files
