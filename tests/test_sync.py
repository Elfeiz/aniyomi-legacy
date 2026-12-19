import importlib.util
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('sync', pathlib.Path(__file__).parents[1] / 'scripts/sync.py')
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)

ENTRY = dict(name='Tachiyomi: Example', pkg='eu.kanade.tachiyomi.extension.en.example',
             apk='tachiyomi-en.example-v1.4.2.apk', lang='en', code=2, version='1.4.2', nsfw=0,
             sources=[dict(id='9223372036854775807', lang='en', name='Example', baseUrl='https://example.com')])

class CompatibilityTests(unittest.TestCase):
    def test_exact_64_bit_source_id(self):
        value = sync.normalize(ENTRY, 'https://example.com/a.apk')
        self.assertEqual(value['sources'][0]['id'], 9223372036854775807)
    def test_unsupported_version_rejected(self):
        with self.assertRaises(ValueError):
            sync.normalize(dict(ENTRY, version='1.6.1', apk='tachiyomi-en.example-v1.6.1.apk'), 'https://example.com/')
    def test_traversal_rejected(self):
        with self.assertRaises(ValueError):
            sync.normalize(dict(ENTRY, apk='../tachiyomi-en.example-v1.4.2.apk'), 'https://example.com/')
    def test_signature_pin(self):
        self.assertEqual(sync.signer_fingerprints('Signer #1 certificate SHA-256 digest: ' + sync.SIGNER + '\n'),[sync.SIGNER])
        self.assertEqual(sync.signer_fingerprints('Signer #1 certificate SHA-1 digest: ffffff\n'),[])
    def test_modern_apksigner_v2_format(self):
        output = "V2 Signer: certificate SHA-256 digest: " + sync.SIGNER + "\n"
        self.assertEqual(sync.signer_fingerprints(output), [sync.SIGNER])
        self.assertTrue(sync.trusted_signer_output(output))
    def test_multiple_schemes_with_same_key(self):
        output = "V2 Signer: certificate SHA-256 digest: " + sync.SIGNER + "\nV3 Signer: certificate SHA-256 digest: " + sync.SIGNER + "\n"
        self.assertTrue(sync.trusted_signer_output(output))
    def test_reject_unexpected_signer(self):
        output = "V2 Signer: certificate SHA-256 digest: " + sync.SIGNER + "\nV3 Signer: certificate SHA-256 digest: " + "0" * 64 + "\n"
        self.assertFalse(sync.trusted_signer_output(output))
        self.assertFalse(sync.trusted_signer_output(""))
    def test_never_select_1_6(self):
        future=dict(packageName=ENTRY['pkg'], extensionLib='1.6', versionName='1.6.1')
        entries, errors = sync.candidate_set([ENTRY], {'extensionList': {'extensions':[future]}})
        self.assertEqual(entries[ENTRY['pkg']]['version'], '1.4.2')
        self.assertFalse(errors)
    def test_placeholder_is_png(self):
        self.assertTrue(sync.png_placeholder().startswith(b'\x89PNG\r\n\x1a\n'))
    def test_uses_official_compatible_update(self):
        future=dict(packageName=ENTRY['pkg'], name='Example', extensionLib='1.5', versionName='1.5.1',
                    versionCode='10', contentWarning='CONTENT_WARNING_NONE',
                    resources={'apkUrl':'https://github.com/keiyoushi/extensions/releases/download/test/tachiyomi-en.example-v1.5.1.apk'}, sources=[])
        entries, errors = sync.candidate_set([ENTRY], {'extensionList': {'extensions':[future]}})
        self.assertEqual(entries[ENTRY['pkg']]['version'], '1.5.1')
        self.assertFalse(errors)

if __name__ == '__main__':
    unittest.main()
