# Aniyomi Legacy

Independent compatibility catalogue for **Aniyomi 0.18.2.1**. The project is not affiliated with Aniyomi or Keiyoushi.

## Add the repository

After the first successful publication, open Aniyomi → More → Settings → Browse → Manga extension repositories and add:

```
https://raw.githubusercontent.com/Elfeiz/aniyomi-legacy/repo/index.min.json
```

Refresh the extension list. If the reader asks you to trust an extension, verify the signing certificate before proceeding. No app downgrade or manga-library migration is needed. Leave existing working extensions installed where they are compatible.

## How it works

The tagged Aniyomi manga loader accepts versions 1.4–1.5 and uses `index.min.json`, with APKs at `apk/<filename>` and icons at `icon/<package>.png`. The current Keiyoushi catalogue lists API 1.6 APKs, which cannot simply be renamed to 1.4 or 1.5.

The initial source is a pinned March 2026 archive of the legacy extension catalogue. The automation downloads candidates from that archive and any explicitly compatible future official Keiyoushi releases. It validates each APK with Android's `apksigner` against Keiyoushi's published certificate fingerprint and independently checks the signed manifest's package, version name and version code using `aapt`. Only original unmodified verified APKs are published. Source IDs remain exact 64-bit integers. No content is included or hosted.

The scheduled workflow runs weekly, can be launched manually and refuses degraded or unverified publication. It compares with the latest upstream catalogue and writes `compatibility.json` listing newer extensions requiring real backports and any omitted entries. `provenance.json` includes the APK hash and origin. It does NOT automatically backport incompatible 1.6 code; this requires source-level adaptation, a consistent separate signing key, and reader/runtime tests.

## Limitations and safety

- An archive APK can be installable while its website is no longer functional. The workflow verifies authenticity and package/API versions, not live reading functionality.
- Original APKs keep their Keiyoushi signing certificate, package and source IDs. Existing newer or separately signed APKs cannot necessarily be replaced in place; back up your Aniyomi library before modifying them.
- Use only sources/content you are authorized to access. This project does not bypass login, DRM, anti-bot controls, or paywalls.
- The legacy catalogue is not a guarantee of matching every source in the current repository. Backports will be added only after compatibility validation.

## Attribution and sources

- [Keiyoushi extensions source](https://github.com/keiyoushi/extensions-source), original contributors / Copyright 2015 Javier Tomás, Apache-2.0.
- [Keiyoushi published signing fingerprint](https://github.com/keiyoushi/extensions/blob/repo/repo.json).
- [Archived legacy catalogue](https://github.com/deeplyarnab/mihon-extensions/tree/469f84e927061cdc9040bc35dbe93357d8dd4455). The original signing certificate is independently verified rather than trusting the mirror.
- [Aniyomi 0.18.2.1](https://github.com/aniyomiorg/aniyomi/tree/v0.18.2.1), specifically MangaExtensionLoader, MangaExtensionApi and ExtensionRepoDto.

The scripts are released under Apache-2.0. Original extension copyrights, notices and third-party rights remain with their respective owners.
