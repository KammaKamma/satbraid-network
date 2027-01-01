import base64
import contextlib
import getpass
import hashlib
import io
import os
import pathlib
import tempfile
import unittest

import check_private

HOME = os.path.expanduser("~")
ROOT = str(pathlib.Path(check_private.__file__).resolve().parent.parent)


class CheckPrivate(unittest.TestCase):
    def refused(self, data):
        with tempfile.TemporaryDirectory() as folder:
            pathlib.Path(folder, "program").write_bytes(b"\0start " + data + b" end\0")
            log = io.StringIO()
            with contextlib.redirect_stderr(log), contextlib.redirect_stdout(io.StringIO()):
                try:
                    check_private.main([folder])
                except SystemExit:
                    self.assertNotIn(HOME, log.getvalue())
                    return True
            return False

    def test_every_form_is_refused(self):
        path = (HOME + "/project").encode()
        user = getpass.getuser().encode()
        for data in (path, path.decode().encode("utf-16-le"), base64.b64encode(ROOT.encode()),
                     hashlib.sha256(HOME.encode()).hexdigest().encode(),
                     hashlib.sha1(HOME.encode()).digest(),
                     hashlib.md5(user).hexdigest().upper().encode(),
                     hashlib.sha512(user + b"\n").digest()):
            self.assertTrue(self.refused(data), data)

    def test_ordinary_content_passes(self):
        self.assertFalse(self.refused(b"/satbraid/crates/core /cargo/registry " + bytes(range(256))))


if __name__ == "__main__":
    unittest.main()
