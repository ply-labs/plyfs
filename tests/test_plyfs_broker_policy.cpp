#include "broker_extension_policy.h"

#include <cstdio>
#include <fstream>
#include <string>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "[FAIL] %s\n", name);
    }
}

}  // namespace

int main() {
    using namespace plyfs::broker;

    // 1. Standard FIPS 180-4 SHA-256 vectors
    check(sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256 empty string");
    check(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256 abc");
    check(sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
          "sha256 two-block vector");

    // 2. Default unconfigured policy allows normal extension unless disabled
    {
        ExtensionLoadPolicy p;
        std::string reason;
        check(evaluate_extension_policy(p, "sample_ext.dll", "", reason), "default policy allows extension");
        check(!p.needs_sha256_for("sample_ext.dll"), "default policy skips sha256");

        p.disabled_names.insert("sample_ext");
        check(!evaluate_extension_policy(p, "SAMPLE_EXT.DLL", "", reason), "disable blocks stem case-insensitively");
        check(reason == "disabled by policy", "disable reason");
    }

    // 3. Opt-in config file parsing (defaults to opt-in) + disable precedence
    {
        const std::string cfg =
            "# comment line\n"
            "; semicolon comment\n"
            "enable=alpha_ext\n"
            "enable=beta_ext.dll\n"
            "disable=beta_ext\n";
        ExtensionLoadPolicy p;
        std::string err;
        check(parse_extension_policy_text(cfg, p, err), "parse opt-in config");
        check(!p.allow_all_when_unconfigured, "config defaults to opt-in mode");

        std::string reason;
        check(evaluate_extension_policy(p, "alpha_ext.dll", "", reason), "enabled stem allowed");
        check(!evaluate_extension_policy(p, "gamma_ext.dll", "", reason), "unlisted extension blocked in opt-in");
        check(reason == "not enabled in opt-in policy", "unlisted reason");
        check(!evaluate_extension_policy(p, "beta_ext.dll", "", reason), "disable overrides enable");
        check(reason == "disabled by policy", "disable precedence reason");
    }

    // 4. SHA-256 pinning and require_sha256=true fail-closed behavior
    {
        const std::string good_hash = sha256_hex("abc");
        const std::string bad_hash = sha256_hex("xyz");
        const std::string cfg =
            "mode=opt-in\n"
            "require_sha256=true\n"
            "enable=alpha_ext\n"
            "enable=unpinned_ext\n"
            "sha256=alpha_ext:" + good_hash + "\n";
        ExtensionLoadPolicy p;
        std::string err;
        check(parse_extension_policy_text(cfg, p, err), "parse pinned config");
        check(p.needs_sha256_for("alpha_ext.dll"), "needs sha256 for enabled pinned ext");
        check(p.needs_sha256_for("unpinned_ext.dll"), "needs sha256 when require_sha256=true");
        check(!p.needs_sha256_for("other_ext.dll"), "no sha256 needed for non-enabled ext");

        std::string reason;
        check(evaluate_extension_policy(p, "alpha_ext.dll", good_hash, reason), "matching sha256 allowed");
        check(!evaluate_extension_policy(p, "alpha_ext.dll", bad_hash, reason), "mismatched sha256 denied");
        check(reason == "sha256 mismatch", "sha256 mismatch reason");
        check(!evaluate_extension_policy(p, "unpinned_ext.dll", good_hash, reason),
              "unpinned denied when require_sha256=true");
        check(reason == "missing required sha256 pin", "missing pin reason");
    }

    // 5. Reject unsafe filenames and malformed configs fail-closed
    {
        ExtensionLoadPolicy p;
        std::string reason;
        check(!evaluate_extension_policy(p, "../evil.dll", "", reason), "reject parent traversal");
        check(!evaluate_extension_policy(p, "sub\\evil.dll", "", reason), "reject backslash");
        check(!evaluate_extension_policy(p, "", "", reason), "reject empty filename");

        std::string err;
        ExtensionLoadPolicy bad_p;
        check(!parse_extension_policy_text("mode=unknown\n", bad_p, err), "reject invalid mode");
        check(!parse_extension_policy_text("sha256=alpha:1234\n", bad_p, err), "reject short sha256");
        check(!parse_extension_policy_text("enable=../escape\n", bad_p, err), "reject traversal in enable");
        check(!parse_extension_policy_text("unknown_key=1\n", bad_p, err), "reject unknown key");
    }

    // 6. File hashing round-trip
    {
        const std::string tmp = "plyfs_broker_policy_sha_tmp.bin";
        {
            std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
            ofs << "abc";
        }
        std::string hex, err;
        check(sha256_file_hex(tmp, hex, err), "sha256_file_hex succeeds");
        check(hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
              "sha256_file_hex matches abc");
        std::remove(tmp.c_str());
    }

    std::printf("[test_plyfs_broker_policy] pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
