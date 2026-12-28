import tempfile
import unittest
from pathlib import Path

import webshell_hunter as w

# Built from pieces so that antivirus tools do not flag this test file
POST = "$_" + "POST['x']"


class Tests(unittest.TestCase):
    def scan(self, name, text, minimum=1):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            return w.scan(t, minimum)

    def test_direct_shells_are_high(self):
        for code in ["ev" + f"al({POST});", "sys" + f"tem({POST});", "ev" + f"al(base64_decode({POST}));"]:
            self.assertEqual(self.scan("a.php", "<?php " + code)[0]["level"], "high", code)

    def test_jsp(self):
        code = "Runtime.getRuntime()" + '.exec(request.getParameter("c"));'
        self.assertEqual(self.scan("a.jsp", code)[0]["level"], "high")

    def test_normal_code_is_quiet(self):
        self.assertEqual(self.scan("index.php", f"<?php echo htmlspecialchars({POST}); ?>"), [])

    def test_location_adds_points(self):
        self.assertEqual(self.scan("uploads/photo.php", "<?php echo 1;")[0]["level"], "low")

    def test_other_extensions_are_skipped(self):
        self.assertEqual(self.scan("note.txt", "ev" + f"al({POST});"), [])


if __name__ == "__main__":
    unittest.main()
