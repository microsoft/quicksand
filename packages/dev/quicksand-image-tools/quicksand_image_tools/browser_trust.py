"""Build-time browser distrust for the compromised eMudhra intermediate CAs.

Certificate source: https://emudhra.we-have-a-problem.com/impacted-intermediates.json
Chromium blocks by SPKI; Firefox's NSS trust records require each certificate,
including the cross-signed variants.
"""

from __future__ import annotations

import json
from pathlib import Path


def _distrusted_certificates() -> list[str]:
    data = Path(__file__).with_name("compromised_ca_certificates.json").read_text()
    return json.loads(data)["certificates"]


def chromium_ca_distrust_files() -> dict[str, bytes]:
    """Return Chromium policy files that block compromised intermediate CAs."""
    policy = json.dumps({"CADistrustedCertificates": _distrusted_certificates()}).encode()
    return {"quicksand-ca-distrust.json": policy}


def firefox_ca_distrust_files() -> dict[str, bytes]:
    """Return Firefox AutoConfig files that distrust compromised CAs in every ESR profile."""
    configuration = (
        "// Quicksand: distrust compromised eMudhra intermediate certificates.\n"
        'var certdb = Components.classes["@mozilla.org/security/x509certdb;1"]\n'
        "    .getService(Components.interfaces.nsIX509CertDB);\n"
        f"for (var certificate of {json.dumps(_distrusted_certificates())}) {{\n"
        '    certdb.addCertFromBase64(certificate, "p,p,p");\n'
        "}\n"
    )
    preferences = (
        'pref("general.config.filename", "quicksand-ca-distrust.cfg");\n'
        'pref("general.config.obscure_value", 0);\n'
    )
    return {
        "quicksand-ca-distrust.cfg": configuration.encode(),
        "quicksand-ca-distrust.js": preferences.encode(),
    }
