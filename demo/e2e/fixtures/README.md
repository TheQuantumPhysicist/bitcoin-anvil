# e2e fixtures

Binary fixtures the e2e driver uploads to the UI's file input. Both
files are generated, deterministic images; neither carries real
secret material (the phrase below is the published SamSigner test
vector already pinned in the engine's tests).

- `seed-qr-words-12.png` - a QR code of the 4-letter abbreviated
  words form of the 12-word phrase
  `obscure bone gas open exotic abuse virus bunker shuffle nasty ship
  dash` (SamSigner hid-wallet's golden test vector), rendered by the
  `qrcodegen` 1.8 crate at error-correction level M (a 33x33 matrix),
  rasterized at scale 8 with a 4-module quiet zone: 328x328,
  8-bit grayscale PNG. The engine's native test
  `seed::qr::tests::image_import_roundtrip` runs the identical
  matrix through the identical raster shape, so the image leg's
  decode path is proven end to end.
- `no-qr-control.png` - the same-size image with no QR pattern
  (flat gray with a dark bar): the honest "No QR code found in this
  image" refusal's input.

Regenerate the QR matrix by re-running the scratch generator against
`qrcodegen` (encode_text of the 4-letter form, ECC Medium) and
rasterizing at scale 8, quiet zone 4; the PNG itself is stored-deflate
grayscale, writable from any PNG encoder.
