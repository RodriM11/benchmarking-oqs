# SPDX-License-Identifier: Apache-2.0
import pytest

from oqsbench import registry


def test_registry_has_every_active_round3_scheme():
    algorithms = registry.load()
    families = {a["family"] for a in algorithms if a["group"] == "round3"}
    assert families == {
        "FAEST", "MAYO", "MQOM", "QR-UOV", "SDitH", "SNOVA", "SQIsign", "UOV"
    }
    names = [a["name"] for a in algorithms]
    assert len(names) == len(set(names))


def test_core_set_covers_every_round3_family():
    core = registry.select(registry.load(), "core")
    assert len({a["family"] for a in core if a["group"] == "round3"}) == 8


def test_select_by_family_and_glob():
    algorithms = registry.load()
    assert {a["family"] for a in registry.select(algorithms, "all", ["mayo"])} == {"MAYO"}
    names = {a["name"] for a in registry.select(algorithms, "core", ["faest-em-128*"])}
    assert names == {"FAEST-EM-128S", "FAEST-EM-128F"}
    with pytest.raises(ValueError, match="nonsense"):
        registry.select(algorithms, "all", ["mayo", "nonsense"])


def test_implementation_follows_the_liboqs_configuration(tmp_path):
    config = tmp_path / "oqsconfig.h"
    config.write_text(
        "#define OQS_ENABLE_SIG_mayo_1 1\n"
        "#define OQS_ENABLE_SIG_mayo_1_avx2 1\n"
        "#define OQS_ENABLE_SIG_mayo_2 1\n"
        "/* #undef OQS_ENABLE_SIG_mayo_2_avx2 */\n"
    )
    macros = registry.enabled_macros(config)
    by_name = {a["name"]: a for a in registry.load()}
    assert registry.implementation(by_name["MAYO-1"], macros) == "avx2"
    assert registry.implementation(by_name["MAYO-2"], macros) == "opt"
    assert registry.implementation(by_name["MAYO-3"], macros) is None
    assert registry.implementation(by_name["ECDSA-P256"], macros) == "openssl"
