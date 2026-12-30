#include "cli/plyrun_interop.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char *name) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL: %s\n", name);
    }
}

void test_plugin_manifest_schema_v2() {
    const std::string toml = plyfs::interop::format_plugin_manifest_toml("0.7.0");
    check(toml.find("schema = 2\n") != std::string::npos, "manifest has schema = 2");
    check(toml.find("product = \"plyfs\"\n") != std::string::npos, "manifest has product = plyfs");
    check(toml.find("version = \"0.7.0\"\n") != std::string::npos, "manifest has version = 0.7.0");
    check(toml.find("tier = \"oss\"\n") != std::string::npos, "manifest has tier = oss");
    check(toml.find("priority = 10\n") != std::string::npos, "manifest has priority = 10");
    check(toml.find("min_core_abi = 1\n") != std::string::npos, "manifest has min_core_abi = 1");
    check(toml.find("binary = \"plyfs\"\n") != std::string::npos, "manifest has binary = plyfs");
    check(toml.find("commands = [\"fs\", \"mount\", \"cowgit\"]\n") != std::string::npos,
          "manifest has commands = [fs, mount, cowgit]");
    check(toml.find("description = \"") != std::string::npos, "manifest has description");
}

void test_hop_depth_guard() {
    int depth = -1;
    std::string err;

    check(plyfs::interop::parse_hop_depth(nullptr, &depth, &err) && depth == 0,
          "unset PLY_HOP_DEPTH defaults to 0");
    check(plyfs::interop::parse_hop_depth("", &depth, &err) && depth == 0,
          "empty PLY_HOP_DEPTH defaults to 0");
    check(plyfs::interop::parse_hop_depth("1", &depth, &err) && depth == 1,
          "parse PLY_HOP_DEPTH=1");
    check(!plyfs::interop::parse_hop_depth("-1", &depth, &err),
          "reject negative PLY_HOP_DEPTH");
    check(!plyfs::interop::parse_hop_depth("abc", &depth, &err),
          "reject non-numeric PLY_HOP_DEPTH");

    int next = -1;
    check(plyfs::interop::next_hop_depth_or_reject(0, &next, &err) && next == 1,
          "hop 0 -> 1 allowed");
    check(plyfs::interop::next_hop_depth_or_reject(1, &next, &err) && next == 2,
          "hop 1 -> 2 allowed (legal 2-hop nesting)");
    check(!plyfs::interop::next_hop_depth_or_reject(2, &next, &err),
          "hop 2 -> 3 rejected fail-closed");
    check(err.find("PLY_HOP_DEPTH") != std::string::npos,
          "hop rejection diagnostic mentions PLY_HOP_DEPTH");
}

void test_mount_session_guard() {
    const std::string tok1 = plyfs::interop::compute_session_token("/mnt/ws-a", "sb-001");
    const std::string tok2 = plyfs::interop::compute_session_token("/mnt/ws-b", "sb-002");
    check(!tok1.empty() && tok1 != tok2, "distinct mount roots yield distinct session tokens");

    std::string updated;
    std::string err;
    check(plyfs::interop::check_and_append_mount_session(nullptr, tok1, &updated, &err) &&
              updated == tok1,
          "first mount session appends cleanly");
    check(plyfs::interop::check_and_append_mount_session(updated.c_str(), tok2, &updated, &err) &&
              updated == (tok1 + "," + tok2),
          "distinct nested mount session appends cleanly");
    check(!plyfs::interop::check_and_append_mount_session(updated.c_str(), tok1, &updated, &err),
          "duplicate mount session rejected fail-closed");
}

void test_isolation_and_runner_validation() {
    std::string norm;
    std::string err;
    check(plyfs::interop::validate_isolation_mode("", &norm, &err) && norm == "isolated",
          "empty isolation defaults to isolated");
    check(plyfs::interop::validate_isolation_mode("isolated", &norm, &err) && norm == "isolated",
          "isolated mode accepted");
    check(plyfs::interop::validate_isolation_mode("fused", &norm, &err) && norm == "fused",
          "fused mode accepted");
    check(!plyfs::interop::validate_isolation_mode("privileged", &norm, &err),
          "invalid isolation mode rejected");

    check(plyfs::interop::validate_runner_subcmd("boost", &err), "runner boost valid");
    check(plyfs::interop::validate_runner_subcmd("pod", &err), "runner pod valid");
    check(plyfs::interop::validate_runner_subcmd("win", &err), "runner win valid");
    check(!plyfs::interop::validate_runner_subcmd("", &err), "empty runner rejected");
    check(!plyfs::interop::validate_runner_subcmd("--evil", &err), "flag-like runner rejected");
    check(!plyfs::interop::validate_runner_subcmd("../bin/sh", &err), "path traversal runner rejected");

    const auto argv = plyfs::interop::build_delegated_argv("/usr/bin/plyrun", "boost", {"python3", "app.py"});
    check(argv.size() == 4 && argv[0] == "/usr/bin/plyrun" && argv[1] == "boost" &&
              argv[2] == "python3" && argv[3] == "app.py",
          "build_delegated_argv preserves runner and user args");
}

void test_state_ref_v1_json_and_file() {
    plyfs::interop::StateRefV1 ref;
    ref.mount_root = "/tmp/ws/mount";
    ref.lower_env_manifest = "/tmp/env/snap.plyenv";
    ref.upper_slab = "/tmp/ws/upper.slab";
    ref.scratch_dirs = {"target", "node_modules/.cache"};
    ref.isolation = "isolated";

    const std::string json = plyfs::interop::serialize_state_ref_json(ref);
    check(json.find("\"format_major\": 1") != std::string::npos, "StateRef has format_major 1");
    check(json.find("\"state_id\": \"state-") != std::string::npos, "StateRef has deterministic state_id");
    check(json.find("\"mount_root\": \"/tmp/ws/mount\"") != std::string::npos, "StateRef has mount_root");
    check(json.find("\"lower_env_manifest\": \"/tmp/env/snap.plyenv\"") != std::string::npos,
          "StateRef has lower_env_manifest");
    check(json.find("\"upper_slab\": \"/tmp/ws/upper.slab\"") != std::string::npos, "StateRef has upper_slab");
    check(json.find("\"scratch_dirs\": [\"target\", \"node_modules/.cache\"]") != std::string::npos,
          "StateRef has scratch_dirs");
    check(json.find("\"isolation\": \"isolated\"") != std::string::npos, "StateRef has isolation");

    const std::filesystem::path tmp_file =
        std::filesystem::temp_directory_path() / "plyfs_test_state_ref_v1.json";
    std::string err;
    check(plyfs::interop::write_state_ref_file(tmp_file, ref, &err), "write_state_ref_file succeeds");
    std::ifstream ifs(tmp_file);
    const std::string read_back((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    check(read_back == json, "StateRef file content matches serialized JSON");
    std::error_code ec;
    std::filesystem::remove(tmp_file, ec);
}

void test_plyrun_discovery() {
    check(plyfs::interop::find_plyrun_executable("/nonexistent/path/to/plyrun").empty(),
          "missing plyrun override returns empty string");

    const std::filesystem::path fake_bin =
        std::filesystem::temp_directory_path() / "plyfs_test_fake_plyrun_bin";
    {
        std::ofstream ofs(fake_bin, std::ios::binary | std::ios::trunc);
        ofs << "#!/bin/sh\nexit 0\n";
    }
#ifndef _WIN32
    ::chmod(fake_bin.c_str(), 0755);
#endif
    check(plyfs::interop::find_plyrun_executable(fake_bin.string()) == fake_bin.string(),
          "executable override plyrun discovered");
    std::error_code ec;
    std::filesystem::remove(fake_bin, ec);
}

} // namespace

int main() {
    test_plugin_manifest_schema_v2();
    test_hop_depth_guard();
    test_mount_session_guard();
    test_isolation_and_runner_validation();
    test_state_ref_v1_json_and_file();
    test_plyrun_discovery();
    check(plyfs::interop::should_prepend_invoked_subcmd("mount"), "invoked mount restores verb");
    check(plyfs::interop::should_prepend_invoked_subcmd("cowgit"), "invoked cowgit restores verb");
    check(!plyfs::interop::should_prepend_invoked_subcmd("fs"), "invoked fs does not prepend");
    check(!plyfs::interop::should_prepend_invoked_subcmd(nullptr), "null invoked cmd does not prepend");
    std::printf("test_plyrun_interop: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
