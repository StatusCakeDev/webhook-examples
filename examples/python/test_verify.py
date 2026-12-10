import base64
import json
import unittest
from pathlib import Path

from verify import InvalidWebhook, parse_public_key, verify

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "vectors.json"


class VectorTests(unittest.TestCase):
    def test_vectors(self):
        cases = json.loads(VECTORS.read_text())["cases"]
        self.assertTrue(cases)

        for case in cases:
            with self.subTest(case["name"]):
                keys = [parse_public_key(k) for k in case["public_keys"]]
                try:
                    verify(
                        case["endpoint_id"],
                        case["webhook_id"],
                        case["webhook_timestamp"],
                        base64.b64decode(case["body_base64"]),
                        case["webhook_signature"],
                        keys,
                        now=case["now"],
                    )
                    accepted = True
                except InvalidWebhook:
                    accepted = False
                self.assertEqual(accepted, case["valid"])


if __name__ == "__main__":
    unittest.main()
