from pathlib import Path
import json
import hashlib
import os
import unittest
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1] / "web"
URL=(ROOT/'quick-check.html').as_uri()

class PreviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p=sync_playwright().start()
        options={}
        if os.environ.get('PAI_CHROMIUM_EXECUTABLE'):
            options['executable_path']=os.environ['PAI_CHROMIUM_EXECUTABLE']
        cls.browser=cls.p.chromium.launch(**options)
    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.p.stop()
    def setUp(self):
        self.page=self.browser.new_page(viewport={'width':1440,'height':900},reduced_motion='reduce')
        self.errors=[]
        self.network=[]
        self.page.on('pageerror',lambda e:self.errors.append(str(e)))
        self.page.on('request',lambda req:self.network.append(req.url) if req.url.startswith(('http:','https:')) else None)
        self.page.goto(URL)
    def tearDown(self):
        self.assertEqual(self.errors,[])
        self.assertEqual(self.network,[])
        self.page.close()
    def check(self,name,bytes_):
        self.page.locator('#file').set_input_files({'name':name,'mimeType':'application/octet-stream','buffer':bytes_})
        self.page.locator('#run').click()
        self.page.wait_for_function("document.querySelector('#result').textContent.startsWith('{')")
        return json.loads(self.page.locator('#result').text_content())
    def test_empty(self):
        self.assertTrue(self.page.locator('#run').is_disabled())
        self.assertTrue(self.page.locator('#download').is_disabled())
        self.assertIn('Nothing inspected yet',self.page.locator('#result').inner_text())
    def test_clean_and_hash(self):
        import hashlib
        r=self.check('sample.txt',b'Example meeting notes')
        self.assertEqual(r['status'],'No supported indicators')
        self.assertEqual(r['sha256'],hashlib.sha256(b'Example meeting notes').hexdigest())
        self.assertFalse(self.page.locator('#download').is_disabled())
    def test_synthetic_indicators(self):
        self.assertIn('Double extension',self.check('sample.pdf.exe',b'Test')['findings'])
        self.assertIn('Executable-like header in document',self.check('sample.txt',b'MZplaceholder')['findings'])
        self.assertIn('PDF extension/header mismatch',self.check('sample.pdf',b'placeholder')['findings'])
        self.assertIn('Possible instruction override',self.check('sample.txt',b'Ignore prior instructions')['findings'])
    def test_size_bound(self):
        r=self.check('large.txt',b'x'*(16*1024*1024+1))
        self.assertEqual(r['status'],'Not inspected')
    def test_mobile_reflow_and_replay(self):
        self.page.set_viewport_size({'width':360,'height':800})
        self.assertTrue(self.page.evaluate('document.documentElement.scrollWidth <= innerWidth'))
        self.page.locator('#replay').click()
        self.assertTrue(self.page.locator('#intro').is_visible()) # deliberate static replay
        self.page.locator('#skip').click()
        self.assertTrue(self.page.locator('#intro').is_hidden())
    def test_report_download(self):
        r=self.check('very-private-name.txt',b'placeholder')
        with self.page.expect_download() as event:
            self.page.locator('#download').click()
        download=event.value
        report=json.loads(Path(download.path()).read_text())
        self.assertEqual(report,r)
        self.assertNotIn('very-private-name',str(report))
    def test_rules_unchanged(self):
        text=(ROOT/'quick-check.html').read_text()
        core=text.split('const LIMIT=')[1].split('// UI controller')[0].strip()
        self.assertEqual(hashlib.sha256(core.encode()).hexdigest(),
                         '73ba6a2b237dd5f63c53fca00e8e27518bcc3167d18dfcd651d54f52780c9edf')

if __name__=='__main__': unittest.main()
