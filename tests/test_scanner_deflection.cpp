#include "runtime/security/scanner_deflection.h"
#include "runtime/manifest/plugin_manifest.h"
#include "vfsbridge/vfsbridge.h"

#include <cstdio>
#include <cstdlib>

namespace {

int g_failures = 0;

void expect_true(bool cond, const char *expr, int line)
{
    if (!cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define EXPECT_TRUE(x) expect_true((x), #x, __LINE__)

void test_capability_bits_non_overlapping()
{
    // Manifest capability bit for remote P2P backends (1u << 6)
    EXPECT_TRUE(fastfs::manifest::MANIFEST_CAP_REMOTE_P2P == (1u << 6));
    EXPECT_TRUE((fastfs::manifest::MANIFEST_CAP_REMOTE_P2P &
                 fastfs::manifest::MANIFEST_CAP_REMOTE_HTTP) == 0);
    EXPECT_TRUE((fastfs::manifest::MANIFEST_CAP_REMOTE_P2P &
                 fastfs::manifest::MANIFEST_CAP_REMOTE_SFTP) == 0);

    // VFSBridge backend capability bit for remote P2P backends (1u << 7)
    EXPECT_TRUE(::BACKEND_CAP_REMOTE_P2P == (1u << 7));
    EXPECT_TRUE((::BACKEND_CAP_REMOTE_P2P & ::BACKEND_CAP_DYNAMIC_METADATA) == 0);
    EXPECT_TRUE((::BACKEND_CAP_REMOTE_P2P & ::BACKEND_CAP_REMOTE_HTTP) == 0);
    EXPECT_TRUE((::BACKEND_CAP_REMOTE_P2P & ::BACKEND_CAP_REMOTE_SFTP) == 0);
}

void test_junk_probe_detection()
{
    using plyfs::security::is_remote_junk_probe_name;

    // Windows shell/explorer probes
    EXPECT_TRUE(is_remote_junk_probe_name("desktop.ini"));
    EXPECT_TRUE(is_remote_junk_probe_name("DESKTOP.INI"));
    EXPECT_TRUE(is_remote_junk_probe_name("/mnt/torrent/sub/Thumbs.db"));
    EXPECT_TRUE(is_remote_junk_probe_name("C:\\mount\\autorun.inf"));
    EXPECT_TRUE(is_remote_junk_probe_name("ehthumbs.db"));
    EXPECT_TRUE(is_remote_junk_probe_name("Folder.jpg"));

    // macOS Finder / Spotlight / AppleDouble probes
    EXPECT_TRUE(is_remote_junk_probe_name(".DS_Store"));
    EXPECT_TRUE(is_remote_junk_probe_name("/a/b/._video.mkv"));
    EXPECT_TRUE(is_remote_junk_probe_name(".metadata_never_index"));
    EXPECT_TRUE(is_remote_junk_probe_name(".Spotlight-V100"));

    // Linux desktop probes
    EXPECT_TRUE(is_remote_junk_probe_name(".directory"));
    EXPECT_TRUE(is_remote_junk_probe_name(".nomedia"));

    // Legitimate files MUST NOT be deflected
    EXPECT_TRUE(!is_remote_junk_probe_name(""));
    EXPECT_TRUE(!is_remote_junk_probe_name("._"));
    EXPECT_TRUE(!is_remote_junk_probe_name("README.md"));
    EXPECT_TRUE(!is_remote_junk_probe_name("model.safetensors"));
    EXPECT_TRUE(!is_remote_junk_probe_name("desktop.ini.bak"));
    EXPECT_TRUE(!is_remote_junk_probe_name("/weights/thumbs.db.txt"));
    EXPECT_TRUE(!is_remote_junk_probe_name("ubuntu-24.04.iso"));
}

void test_scanner_process_detection()
{
    using plyfs::security::is_known_scanner_process_name;

    // Windows AV / Search / Thumbnail host
    EXPECT_TRUE(is_known_scanner_process_name("MsMpEng.exe"));
    EXPECT_TRUE(is_known_scanner_process_name("C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe"));
    EXPECT_TRUE(is_known_scanner_process_name("SearchProtocolHost.exe"));
    EXPECT_TRUE(is_known_scanner_process_name("SearchIndexer.exe"));
    EXPECT_TRUE(is_known_scanner_process_name("dllhost.exe"));

    // Linux indexers (including 15-char /proc/<pid>/comm truncation)
    EXPECT_TRUE(is_known_scanner_process_name("tracker-miner-f\n"));
    EXPECT_TRUE(is_known_scanner_process_name("tracker-miner-fs-3"));
    EXPECT_TRUE(is_known_scanner_process_name("tracker-extract"));
    EXPECT_TRUE(is_known_scanner_process_name("/usr/bin/updatedb.plocate"));
    EXPECT_TRUE(is_known_scanner_process_name("updatedb\n"));
    EXPECT_TRUE(is_known_scanner_process_name("baloo_file_extr"));

    // Normal user workloads MUST NOT be deflected
    EXPECT_TRUE(!is_known_scanner_process_name(""));
    EXPECT_TRUE(!is_known_scanner_process_name("python3"));
    EXPECT_TRUE(!is_known_scanner_process_name("ffmpeg"));
    EXPECT_TRUE(!is_known_scanner_process_name("mpv"));
    EXPECT_TRUE(!is_known_scanner_process_name("plyrun"));
    EXPECT_TRUE(!is_known_scanner_process_name("explorer.exe"));
    EXPECT_TRUE(!is_known_scanner_process_name("test_scanner_deflection"));
}

void test_remote_read_timeout_clamping()
{
    using plyfs::security::clamp_remote_read_timeout_ms;
    using plyfs::security::kDefaultRemoteReadTimeoutMs;
    using plyfs::security::kMinRemoteReadTimeoutMs;
    using plyfs::security::kMaxRemoteReadTimeoutMs;

    EXPECT_TRUE(clamp_remote_read_timeout_ms(0) == kDefaultRemoteReadTimeoutMs);
    EXPECT_TRUE(clamp_remote_read_timeout_ms(10) == kMinRemoteReadTimeoutMs);
    EXPECT_TRUE(clamp_remote_read_timeout_ms(15000) == 15000);
    EXPECT_TRUE(clamp_remote_read_timeout_ms(9999999) == kMaxRemoteReadTimeoutMs);

    plyfs::security::RemoteReadPolicy def{};
    EXPECT_TRUE(def.deflect_junk_probes);
    EXPECT_TRUE(def.deflect_scanner_processes);
    EXPECT_TRUE(def.read_timeout_ms == kDefaultRemoteReadTimeoutMs);
}

void test_linux_self_pid_not_scanner()
{
    EXPECT_TRUE(!plyfs::security::is_scanner_pid_linux(0));
    EXPECT_TRUE(!plyfs::security::is_scanner_pid_linux(-1));
}

} // namespace

int main()
{
    test_capability_bits_non_overlapping();
    test_junk_probe_detection();
    test_scanner_process_detection();
    test_remote_read_timeout_clamping();
    test_linux_self_pid_not_scanner();

    if (g_failures != 0) {
        std::fprintf(stderr, "test_scanner_deflection: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_scanner_deflection: ALL PASS\n");
    return 0;
}
