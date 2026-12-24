#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate config/algorithms.csv from the pinned liboqs and oqs-provider sources.

Sizes, levels and implementations come from the liboqs data sheets and the
OpenSSL and TLS names from oqs-provider's generate.yml, so the registry
cannot drift from the versions being measured. Needs PyYAML; the benchmark
itself does not. Run scripts/build.sh sources first.
"""

import argparse
import csv
import re
import sys
from pathlib import Path

import yaml

ROUND3 = ["faest", "mayo", "mqom", "qruov", "sdith", "snova", "sqisign", "uov"]
# A yardstick, kept small because every algorithm costs measuring time: the
# standards NIST compares the candidates with, and what is deployed today.
PQ_BASELINES = {
    "ml_dsa": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    "slh_dsa": ["SLH_DSA_PURE_SHA2_128S", "SLH_DSA_PURE_SHA2_128F"],
}
FAMILY_NAMES = {
    "faest": "FAEST",
    "mayo": "MAYO",
    "mqom": "MQOM",
    "qruov": "QR-UOV",
    "sdith": "SDitH",
    "snova": "SNOVA",
    "sqisign": "SQIsign",
    "uov": "UOV",
    "ml_dsa": "ML-DSA",
    "slh_dsa": "SLH-DSA",
}
# Measured through OpenSSL. The signature size is the DER maximum, the public key
# an uncompressed point, and the level the one it is usually compared with.
ECDSA_P256 = {
    "name": "ECDSA-P256", "family": "ECDSA", "group": "classical", "backend": "openssl",
    "level": 1, "pk_bytes": 65, "sk_bytes": 32, "sig_bytes": 72, "liboqs_id": "",
    "implementations": "openssl", "evp_name": "EC:P-256",
    "tls_sigalg": "ecdsa_secp256r1_sha256", "core": 1,
}
FIELDS = [
    "name", "family", "group", "backend", "level", "pk_bytes", "sk_bytes",
    "sig_bytes", "liboqs_id", "implementations", "evp_name", "tls_sigalg", "core",
]


def openssl_names(variant):
    """Key type and TLS scheme of an algorithm; the latter is empty without TLS.

    OpenSSL implements ML-DSA and SLH-DSA itself, under its own names, and
    oqs-provider then leaves them out.
    """
    name = variant["name"]
    if name.startswith("mldsa"):
        return f"ML-DSA-{name[5:]}", name
    slh = re.fullmatch(r"slhdsa(sha2|shake)(\d+[sf])", name)
    if slh:
        return f"SLH-DSA-{slh[1].upper()}-{slh[2]}", f"slhdsa_{slh[1]}_{slh[2]}"
    return name, name if variant["enable_tls"] else ""


def provider_variants(path):
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    out = {}
    for family in config["sigs"]:
        for variant in family["variants"]:
            key = variant["oqs_meth"].removeprefix("OQS_SIG_alg_")
            out[key] = variant
    return out


def liboqs_ids(path):
    pattern = r'#define OQS_SIG_alg_(\w+) "([^"]+)"'
    return {name: ident for ident, name in re.findall(pattern, path.read_text("utf-8"))}


def rows(liboqs, provider):
    ids = liboqs_ids(liboqs / "src" / "sig" / "sig.h")
    variants = provider_variants(provider / "oqs-template" / "generate.yml")
    for sheet in ROUND3 + list(PQ_BASELINES):
        path = liboqs / "docs" / "algorithms" / "sig" / f"{sheet}.yml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if sheet in ROUND3 and int(data["nist-round"]) != 3:
            sys.exit(f"{sheet}: liboqs no longer lists this as a round 3 scheme")
        for params in data["parameter-sets"]:
            if sheet in PQ_BASELINES and params["name"] not in PQ_BASELINES[sheet]:
                continue
            liboqs_id = ids[params["name"]]
            variant = variants.get(liboqs_id)
            if variant is None:
                sys.exit(f"{params['name']}: no oqs-provider entry for {liboqs_id}")
            evp_name, tls_sigalg = openssl_names(variant)
            yield {
                "name": params["name"],
                "family": FAMILY_NAMES[sheet],
                "group": "round3" if sheet in ROUND3 else "pq-baseline",
                "backend": "liboqs",
                "level": params["claimed-nist-level"],
                "pk_bytes": params["length-public-key"],
                "sk_bytes": params["length-secret-key"],
                "sig_bytes": params["length-signature"],
                "liboqs_id": liboqs_id,
                "implementations": "|".join(
                    dict.fromkeys(i["upstream-id"] for i in params["implementations"])
                ),
                "evp_name": evp_name,
                "tls_sigalg": tls_sigalg,
                "core": int(bool(tls_sigalg) and bool(variant["enable"])),
            }
    yield ECDSA_P256


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--liboqs", type=Path, default=Path(".deps/src/liboqs"))
    parser.add_argument("--provider", type=Path, default=Path(".deps/src/oqs-provider"))
    parser.add_argument("--output", type=Path, default=Path("config/algorithms.csv"))
    args = parser.parse_args()
    table = list(rows(args.liboqs, args.provider))
    with args.output.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(table)


if __name__ == "__main__":
    main()
