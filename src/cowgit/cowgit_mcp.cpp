/**
 * @file cowgit_mcp.cpp
 *
 * Pure-MIT stdio JSON-RPC 2.0 MCP server (`cowgit mcp`).
 * Supports both newline-delimited JSON-RPC (MCP 2024-11-05 stdio transport)
 * and Content-Length framed messages transparently.
 */

#include "cowgit_mcp.h"
#include "cowgit_plaza.h"

#include "cowgit_config.h"
#include "cowgit_diff.h"
#include "cowgit_engine.h"
#include "cowgit_git.h"
#include "cowgit_json.h"
#include "cowgit_profiles.h"
#include "cowgit_store.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
#include <algorithm>
#include <functional>
#include <cctype>
#include <chrono>
#include <ctime>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifndef COWGIT_VERSION_STRING
#define COWGIT_VERSION_STRING "0.6.0"
#endif

namespace cowgit {

namespace {

bool read_mcp_message(std::string *out, bool *used_content_length) {
    if (!out) return false;
    out->clear();
    if (used_content_length) *used_content_length = false;

    std::string line;
    while (std::getline(std::cin, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.empty()) continue;

        // Content-Length framing (LSP / legacy MCP clients)
        std::string lower = line;
        for (char &c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (lower.rfind("content-length:", 0) == 0) {
            const std::size_t len = static_cast<std::size_t>(std::strtoull(line.c_str() + 15, nullptr, 10));
            // Consume remaining headers until blank line
            while (std::getline(std::cin, line)) {
                while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
                if (line.empty()) break;
            }
            if (len == 0 || len > 16u * 1024u * 1024u) return false;
            out->resize(len);
            if (!std::cin.read(&(*out)[0], static_cast<std::streamsize>(len))) return false;
            if (used_content_length) *used_content_length = true;
            return true;
        }

        // Standard MCP stdio transport: one JSON-RPC message per line
        *out = line;
        return true;
    }
    return false;
}

void write_mcp_message(const std::string &payload, bool use_content_length) {
    if (use_content_length) {
        std::printf("Content-Length: %zu\r\n\r\n%s", payload.size(), payload.c_str());
    } else {
        std::printf("%s\n", payload.c_str());
    }
    std::fflush(stdout);
}

// Extract raw JSON value for "id" (may be integer, string, or null)
bool extract_json_id(const std::string &msg, std::string *id_raw) {
    const std::string needle = "\"id\"";
    std::size_t p = msg.find(needle);
    if (p == std::string::npos) return false;
    p = msg.find(':', p + needle.size());
    if (p == std::string::npos) return false;
    ++p;
    while (p < msg.size() && std::isspace(static_cast<unsigned char>(msg[p]))) ++p;
    if (p >= msg.size()) return false;
    if (msg[p] == '"') {
        std::size_t q = p + 1;
        while (q < msg.size()) {
            if (msg[q] == '\\' && q + 1 < msg.size()) { q += 2; continue; }
            if (msg[q] == '"') { ++q; break; }
            ++q;
        }
        *id_raw = msg.substr(p, q - p);
        return true;
    }
    std::size_t q = p;
    while (q < msg.size() && msg[q] != ',' && msg[q] != '}' && !std::isspace(static_cast<unsigned char>(msg[q]))) {
        ++q;
    }
    *id_raw = msg.substr(p, q - p);
    return !id_raw->empty();
}

// Extract nested JSON object by key (e.g., "params", "arguments")
bool extract_json_object(const std::string &src, const std::string &key, std::string *out) {
    const std::string needle = "\"" + key + "\"";
    std::size_t p = src.find(needle);
    if (p == std::string::npos) return false;
    p = src.find(':', p + needle.size());
    if (p == std::string::npos) return false;
    ++p;
    while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
    if (p >= src.size() || src[p] != '{') return false;
    int depth = 0;
    bool in_str = false;
    for (std::size_t i = p; i < src.size(); ++i) {
        const char c = src[i];
        if (in_str) {
            if (c == '\\' && i + 1 < src.size()) { ++i; continue; }
            if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') in_str = true;
        else if (c == '{') ++depth;
        else if (c == '}') {
            --depth;
            if (depth == 0) {
                *out = src.substr(p, i - p + 1);
                return true;
            }
        }
    }
    return false;
}

std::string build_tools_list_json() {
    return
        "{\"tools\":["
        "{\"name\":\"sandbox_create\","
        "\"description\":\"Create an instant Copy-on-Write isolated sandbox from a Git repository (inherits dirty edits and ignored deps without copying .git packs).\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository (defaults to current working directory).\"},"
        "\"name\":{\"type\":\"string\",\"description\":\"Optional short slug name for the sandbox.\"},"
        "\"include_dirty\":{\"type\":\"boolean\",\"description\":\"Include uncommitted edits and gitignored dependencies (default true).\"},"
        "\"frontend\":{\"type\":\"string\",\"description\":\"Optional mount engine override (auto|fuse3|dokan|winfsp|apfs).\"},"
        "\"upper_mode\":{\"type\":\"string\",\"description\":\"Optional upper storage mode (auto|slab|ntfs). Use 'slab' for single-file log-structured high-speed small-file I/O and O(1) rollback/destroy.\"}"
        "}}},"
        "{\"name\":\"sandbox_list\","
        "\"description\":\"List active and unmounted CowGit sandboxes in the repository store (useful after context compaction or session resume).\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional path to the base Git repository (defaults to current working directory).\"}"
        "}}},"
        "{\"name\":\"sandbox_snapshot\","
        "\"description\":\"Take a lightweight checkpoint snapshot of the sandbox COW layer before risky operations.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"label\":{\"type\":\"string\",\"description\":\"Optional human-readable snapshot label.\"}"
        "}}},"
        "{\"name\":\"sandbox_reset\","
        "\"description\":\"Roll back the sandbox to a previous snapshot or clean initial state. Ensure no shell CWD is inside the sandbox view before calling.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"snapshot_id\":{\"type\":\"string\",\"description\":\"Optional snapshot ID or label (omit to reset to initial state).\"}"
        "}}},"
        "{\"name\":\"sandbox_reset_env\","
        "\"description\":\"Reset private COW changes under one or all configured env submounts (e.g. node_modules) while retaining unrelated source edits and the shared env snapshot. Reports usable_ms separately from physical reclaim_ms.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox or worktree ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"mount\":{\"type\":\"string\",\"description\":\"Optional relative submount prefix to reset (omit to reset all configured env submounts).\"}"
        "}}},"
        "{\"name\":\"sandbox_diff\","
        "\"description\":\"List files added, modified, or deleted in the sandbox COW layer, with optional bounded unified diff patch.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"stat_only\":{\"type\":\"boolean\",\"description\":\"Return summary counts only.\"},"
        "\"include_patch\":{\"type\":\"boolean\",\"description\":\"Include bounded unified diff patch text (default false, capped at 32 KiB).\"}"
        "}}},"
        "{\"name\":\"sandbox_apply\","
        "\"description\":\"Apply verified sandbox file changes back to the base repository working tree, with concurrent base-repo conflict precheck.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"dry_run\":{\"type\":\"boolean\",\"description\":\"Preview changes and conflict precheck without modifying base repo.\"},"
        "\"force\":{\"type\":\"boolean\",\"description\":\"Overwrite base_repo files even if modified after sandbox creation (default false).\"},"
        "\"destroy_after\":{\"type\":\"boolean\",\"description\":\"Unmount and destroy the sandbox immediately after a successful non-dry-run apply (default false).\"}"
        "}}},"
        "{\"name\":\"sandbox_promote\","
        "\"description\":\"Fetch commits created inside the sandbox into a named branch in the base repository.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\",\"branch\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"},"
        "\"branch\":{\"type\":\"string\",\"description\":\"Target branch name in the base repository.\"},"
        "\"destroy_after\":{\"type\":\"boolean\",\"description\":\"Unmount and destroy the sandbox immediately after promoting (default false).\"}"
        "}}},"
        "{\"name\":\"sandbox_destroy\","
        "\"description\":\"Unmount and completely remove a sandbox and its temporary store.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"sandbox_id\"],\"properties\":{"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Sandbox ID or mounted view path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"}"
        "}}},"
        "{\"name\":\"sandbox_exec\","
        "\"description\":\"Run a command inside an existing or ephemeral Copy-on-Write sandbox in a single tool call, returning exit_code, bounded stdout/stderr, and COW diff summary.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"command\":{\"type\":\"string\",\"description\":\"Shell command string to run inside the sandbox mountpoint (mutually exclusive with argv).\"},"
        "\"argv\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"Direct argv array to execute without shell interpolation (mutually exclusive with command).\"},"
        "\"sandbox_id\":{\"type\":\"string\",\"description\":\"Optional existing sandbox ID/path; omit to spin up an ephemeral sandbox automatically.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository (recommended on every call).\"},"
        "\"name\":{\"type\":\"string\",\"description\":\"Optional slug name when creating an ephemeral sandbox.\"},"
        "\"include_dirty\":{\"type\":\"boolean\",\"description\":\"Include uncommitted edits and gitignored deps when creating an ephemeral sandbox (default true).\"},"
        "\"frontend\":{\"type\":\"string\",\"description\":\"Optional mount engine override when creating an ephemeral sandbox.\"},"
        "\"auto_destroy\":{\"type\":\"boolean\",\"description\":\"Destroy sandbox after execution (defaults to true for ephemeral sandboxes, false when sandbox_id is provided).\"},"
        "\"include_diff\":{\"type\":\"boolean\",\"description\":\"Include COW change summary after execution (default true).\"},"
        "\"max_output_bytes\":{\"type\":\"integer\",\"description\":\"Max bytes captured per stdout/stderr stream (default 16384, max 65536).\"},"
        "\"timeout_ms\":{\"type\":\"integer\",\"description\":\"Command execution timeout in milliseconds (default 60000, min 1000, max 600000). On timeout the process tree is terminated and ERR_TIMEOUT is returned.\"}"
        "}}},"
        "{\"name\":\"cowgit_doctor\","
        "\"description\":\"Inspect CowGit runtime health, active mount engine, available frontends (including external plugins), and leftover mounts.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional path to the base Git repository to inspect store health.\"}"
        "}}},"
        "{\"name\":\"worktree_add\","
        "\"description\":\"Create an instant Copy-on-Write Git worktree with clean HEAD semantics plus selective COW sharing of gitignored dependencies (e.g. node_modules, .venv) from .cowgit.toml or share_ignored.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository (defaults to current working directory).\"},"
        "\"branch\":{\"type\":\"string\",\"description\":\"Branch name to create (or checkout when create_branch=false).\"},"
        "\"create_branch\":{\"type\":\"boolean\",\"description\":\"Create a new branch named 'branch' (default true when branch is set).\"},"
        "\"start_ref\":{\"type\":\"string\",\"description\":\"Start commit/ref for the worktree (default HEAD).\"},"
        "\"path\":{\"type\":\"string\",\"description\":\"Optional mount path (defaults to .cowgit/worktrees/<id>/view).\"},"
        "\"share_ignored\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"Optional extra gitignored paths to share via COW (merged with .cowgit.toml).\"},"
#ifdef _WIN32
        "\"fsmonitor\":{\"type\":\"boolean\",\"description\":\"Experimental WinFsp monitor for this mount only. Requires a detached worktree and existing extensions.worktreeConfig=true.\"},"
#endif
        "\"frontend\":{\"type\":\"string\",\"description\":\"Optional mount engine override (auto|fuse3|dokan|winfsp|apfs).\"},"
        "\"upper_mode\":{\"type\":\"string\",\"description\":\"Optional upper storage mode (auto|slab|ntfs). Use 'slab' for single-file log-structured high-speed small-file I/O and O(1) rollback/destroy.\"}"
        "}}},"
        "{\"name\":\"worktree_list\","
        "\"description\":\"List CowGit COW worktrees and their mount status.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional path to the base Git repository (defaults to current working directory).\"}"
        "}}},"
        "{\"name\":\"worktree_remove\","
        "\"description\":\"Unmount and remove a CowGit COW worktree and prune its Git worktree metadata.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"worktree_id\"],\"properties\":{"
        "\"worktree_id\":{\"type\":\"string\",\"description\":\"Worktree ID or mounted path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo path if MCP server CWD differs from repo.\"}"
        "}}},"
        "{\"name\":\"worktree_mount\","
        "\"description\":\"Remount an existing unmounted CowGit worktree (by worktree_id or path) or all unmounted worktrees in base_repo (all=true), preserving uncommitted and untracked upper data.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"worktree_id\":{\"type\":\"string\",\"description\":\"Worktree ID or mount path to remount.\"},"
        "\"path\":{\"type\":\"string\",\"description\":\"Optional alias for worktree_id when identifying a worktree by its mount path.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional path to the base Git repository (defaults to current working directory).\"},"
        "\"all\":{\"type\":\"boolean\",\"description\":\"Remount all unmounted worktrees in base_repo (default false).\"},"
        "\"adopt_stray\":{\"type\":\"boolean\",\"description\":\"Migrate stray files written while unmounted into the upper layer before remounting (default false).\"},"
        "\"frontend\":{\"type\":\"string\",\"description\":\"Optional mount engine override (auto|fuse3|dokan|winfsp|apfs).\"}"
        "}}},"
        "{\"name\":\"recover\","
        "\"description\":\"Scan and remount unmounted CowGit worktrees and sandboxes whose worker exited after a crash, reboot, or upgrade.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional path to the base Git repository (defaults to current working directory).\"},"
        "\"all\":{\"type\":\"boolean\",\"description\":\"Recover across all known .cowgit roots in the machine-wide workspace index (default false).\"},"
        "\"dry_run\":{\"type\":\"boolean\",\"description\":\"Report what would be recovered without mounting (default false).\"},"
        "\"frontend\":{\"type\":\"string\",\"description\":\"Optional mount engine override (auto|fuse3|dokan|winfsp|apfs).\"}"
        "}}},"
        "{\"name\":\"plyfs_inspect\","
        "\"description\":\"Zero-extract read-only inspection of disk images, archives, containers, or remote URIs (28+ formats: .qcow2, .vhdx, .vmdk, .squashfs, .erofs, .ext4, .btrfs, .fat32, .wim, .dwarfs, .iso, .zip, .tar.*, sftp://). Prefer over 7z/tar/qemu-nbd.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"image\"],\"properties\":{"
        "\"image\":{\"type\":\"string\",\"description\":\"Path or URI to the image, archive, virtual disk, or remote source.\"},"
        "\"json\":{\"type\":\"boolean\",\"description\":\"Return structured JSON metadata when supported (default true).\"}"
        "}}},"
        "{\"name\":\"plyfs_ls\","
        "\"description\":\"List directory entries inside a disk image, archive, or container without extracting or mounting.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"image\"],\"properties\":{"
        "\"image\":{\"type\":\"string\",\"description\":\"Path or URI to the image or archive.\"},"
        "\"path\":{\"type\":\"string\",\"description\":\"Inner directory path to list (default '/').\"},"
        "\"max_output_bytes\":{\"type\":\"integer\",\"description\":\"Max bytes captured (default 32768, max 65536).\"}"
        "}}},"
        "{\"name\":\"plyfs_cat\","
        "\"description\":\"Read a file directly from inside a disk image, archive, or container without extracting or mounting.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"image\",\"path\"],\"properties\":{"
        "\"image\":{\"type\":\"string\",\"description\":\"Path or URI to the image or archive.\"},"
        "\"path\":{\"type\":\"string\",\"description\":\"Inner file path to read (e.g. '/etc/os-release' or '/HELLO.TXT').\"},"
        "\"max_bytes\":{\"type\":\"integer\",\"description\":\"Max bytes returned (default 32768, max 65536).\"}"
        "}}},"
        "{\"name\":\"plyfs_doctor\","
        "\"description\":\"Check PlyFS CLI, filesystem backend plugins, and mount driver readiness.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"json\":{\"type\":\"boolean\",\"description\":\"Return structured JSON report (default true).\"}"
        "}}},"
        "{\"name\":\"env_status\","
        "\"description\":\"Read-only inspection of plyfs-env tool availability, global ~/.plyfs/store/env cache entries, and heavy dependency directories (node_modules, .venv, target, etc.) in base_repo.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional path to the repository to scan for heavy dependency directories (defaults to current working directory).\"}"
        "}}}"
        ",{\"name\":\"plaza_claim\","
        "\"description\":\"Claim a local file/directory scope lease in .cowgit/plaza/ to coordinate parallel agents (T1 non-blocking vs T2 conflict detection).\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"agent\",\"scope\"],\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository.\"},"
        "\"agent\":{\"type\":\"string\",\"description\":\"Agent identifier.\"},"
        "\"worktree_id\":{\"type\":\"string\",\"description\":\"Optional worktree or sandbox ID.\"},"
        "\"scope\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"List of relative file/directory scopes to lease.\"},"
        "\"summary\":{\"type\":\"string\",\"description\":\"Short one-line summary of planned work.\"},"
        "\"ttl_sec\":{\"type\":\"integer\",\"description\":\"Lease TTL in seconds (default 3600).\"},"
        "\"force\":{\"type\":\"boolean\",\"description\":\"Override T2 conflict (default false).\"}"
        "}}},"
        "{\"name\":\"plaza_release\","
        "\"description\":\"Release active plaza lease(s) by lease_id, agent name, or worktree_id.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"target\"],\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository.\"},"
        "\"target\":{\"type\":\"string\",\"description\":\"Lease ID, agent name, or worktree ID to release.\"}"
        "}}},"
        "{\"name\":\"plaza_status\","
        "\"description\":\"Read active agent leases and the rolling 20-entry plaza feed (<300 tokens).\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository.\"},"
        "\"limit\":{\"type\":\"integer\",\"description\":\"Max feed entries to return (default 20).\"}"
        "}}},"
        "{\"name\":\"plaza_post\","
        "\"description\":\"Post a structured message (LEASE, CROSS_NOTICE, NEED_ACTION, MERGED) to the local plaza rolling feed.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"type\",\"agent\",\"summary\"],\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository.\"},"
        "\"type\":{\"type\":\"string\",\"description\":\"Message type: LEASE | CROSS_NOTICE | NEED_ACTION | MERGED.\"},"
        "\"agent\":{\"type\":\"string\",\"description\":\"Agent identifier.\"},"
        "\"worktree_id\":{\"type\":\"string\",\"description\":\"Optional worktree or sandbox ID.\"},"
        "\"summary\":{\"type\":\"string\",\"description\":\"Short message summary.\"},"
        "\"scope\":{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"description\":\"Optional affected paths.\"}"
        "}}},"
        "{\"name\":\"env_status_du\","
        "\"description\":\"Report physical UPPER and SCRATCH disk usage across all worktrees/sandboxes in base_repo plus soft-quota status.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the base Git repository.\"}"
        "}}},"
        "{\"name\":\"env_park\","
        "\"description\":\"Archive/park a heavy dependency directory (e.g. node_modules, target) via native plyfs-env to reclaim disk space.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"path\"],\"properties\":{"
        "\"path\":{\"type\":\"string\",\"description\":\"Directory path to park.\"},"
        "\"timeout_ms\":{\"type\":\"integer\",\"description\":\"Execution timeout in milliseconds (default 120000).\"}"
        "}}},"
        "{\"name\":\"env_wake\","
        "\"description\":\"Restore/wake a previously parked dependency directory via native plyfs-env.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"path\"],\"properties\":{"
        "\"path\":{\"type\":\"string\",\"description\":\"Directory path to wake.\"},"
        "\"timeout_ms\":{\"type\":\"integer\",\"description\":\"Execution timeout in milliseconds (default 120000).\"}"
        "}}},"
        "{\"name\":\"env_npm_ci\","
        "\"description\":\"Run cached npm ci via native plyfs-env with COW deduplication and timeout guard.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"cwd\":{\"type\":\"string\",\"description\":\"Project directory containing package-lock.json.\"},"
        "\"timeout_ms\":{\"type\":\"integer\",\"description\":\"Execution timeout in milliseconds (default 180000).\"}"
        "}}},"
        "{\"name\":\"env_dedup\","
        "\"description\":\"Run native plyfs-env dedup across a workspace or store to reclaim duplicate dependency blocks.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"path\"],\"properties\":{"
        "\"path\":{\"type\":\"string\",\"description\":\"Directory path to deduplicate.\"},"
        "\"dry_run\":{\"type\":\"boolean\",\"description\":\"Preview savings without modifying files (default false).\"},"
        "\"timeout_ms\":{\"type\":\"integer\",\"description\":\"Execution timeout in milliseconds (default 120000).\"}"
        "}}},"
        "{\"name\":\"workspace_init\","
        "\"description\":\"Initialize an empty directory as a Managed CowGit Workspace Root with ESCAPE_HATCH.txt, .cowgit/config.json, and automatic background env defaults.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"dir\"],\"properties\":{"
        "\"dir\":{\"type\":\"string\",\"description\":\"Absolute path to an empty (or new) directory to initialize as a managed workspace.\"},"
        "\"force\":{\"type\":\"boolean\",\"description\":\"Allow initializing a non-empty directory (default false).\"},"
        "\"auto_env\":{\"type\":\"boolean\",\"description\":\"Enable automatic background lockfile env binding (default true).\"},"
        "\"default_upper\":{\"type\":\"string\",\"description\":\"Default upper storage backend (auto|slab|local).\"}"
        "}}},"
        "{\"name\":\"env_inspect\","
        "\"description\":\"Inspect detected declarative ecosystem profiles (Node, Rust, Python, Go, CMake), scratch paths, and lockfile env hints for a repository.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the repository to inspect (defaults to current working directory).\"}"
        "}}},"
        "{\"name\":\"env_resolve\","
        "\"description\":\"Resolve lockfile SHA-256 hashes against the local PlyFS env lockindex to see which read-only env images match automatically.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Path to the repository (defaults to current working directory).\"},"
        "\"git_ref\":{\"type\":\"string\",\"description\":\"Optional Git ref/branch to hash lockfiles from (default HEAD/working tree).\"}"
        "}}},"
        "{\"name\":\"env_capture\","
        "\"description\":\"Seal a dependency directory (e.g. node_modules, .venv) into a pure-MIT read-only image and register it in lockindex via plyfs-env.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"path\"],\"properties\":{"
        "\"path\":{\"type\":\"string\",\"description\":\"Dependency directory path to capture/seal.\"},"
        "\"lockfile\":{\"type\":\"string\",\"description\":\"Optional lockfile path to bind the sealed image SHA-256 in lockindex.\"},"
        "\"name\":{\"type\":\"string\",\"description\":\"Optional friendly env name.\"},"
        "\"timeout_ms\":{\"type\":\"integer\",\"description\":\"Execution timeout in milliseconds (default 180000).\"}"
        "}}},"
        "{\"name\":\"salvage\","
        "\"description\":\"Export uncommitted upper-layer files from a CowGit entry to a plain native directory without requiring an active mount (disaster recovery).\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"target\",\"out_dir\"],\"properties\":{"
        "\"target\":{\"type\":\"string\",\"description\":\"Entry ID or mount path to salvage.\"},"
        "\"out_dir\":{\"type\":\"string\",\"description\":\"Destination plain directory to write salvaged files into.\"},"
        "\"base_repo\":{\"type\":\"string\",\"description\":\"Optional base repo or workspace path.\"}"
        "}}},"
        "{\"name\":\"restore\","
        "\"description\":\"Escape Hatch: convert a CowGit managed repo back into a plain native Git working tree with all uncommitted changes preserved.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"target\"],\"properties\":{"
        "\"target\":{\"type\":\"string\",\"description\":\"Managed repo path or entry ID to restore to native Git.\"},"
        "\"keep_store\":{\"type\":\"boolean\",\"description\":\"Keep .cowgit store backup after restoring (default false).\"}"
        "}}},"
        "{\"name\":\"workspace_env\","
        "\"description\":\"Return Dev Drive artifact cache redirection environment variables (XDG_CACHE_HOME, MAVEN_ARGS localRepository, GRADLE_USER_HOME, NPM/PNPM/PIP/UV/Go/sccache/ccache) for a managed workspace without moving host credentials.\","
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
        "\"dir\":{\"type\":\"string\",\"description\":\"Managed workspace path or any directory inside it (defaults to CWD).\"}"
        "}}},"
        "{\"name\":\"env_audit_meta\","
        "\"description\":\"Opt-in metadata-only directory tree collector for LLM classification (seal vs scratch vs exclude). Never opens or reads file contents/passwords. Disabled by default unless workspace llm_safety_audit=true or force=true.\","
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"path\"],\"properties\":{"
        "\"path\":{\"type\":\"string\",\"description\":\"Directory path to inspect metadata for.\"},"
        "\"workspace_dir\":{\"type\":\"string\",\"description\":\"Optional managed workspace root to check llm_safety_audit opt-in flag.\"},"
        "\"max_depth\":{\"type\":\"integer\",\"description\":\"Maximum directory depth to scan (default 4).\"},"
        "\"max_entries\":{\"type\":\"integer\",\"description\":\"Maximum metadata entries to return (default 500).\"},"
        "\"force\":{\"type\":\"boolean\",\"description\":\"Explicitly run metadata scan even when workspace llm_safety_audit is disabled (default false).\"}"
        "}}}"
        "]}";
}

fs::path resolve_store_root_for_list(const std::string &base_repo,
                                     const std::string &explicit_store_dir) {
    std::error_code ec;
    const fs::path probe = base_repo.empty() ? fs::current_path(ec) : fs::path(base_repo);
    BaseRepoInfo base;
    if (detect_base_repo(probe, explicit_store_dir, &base, nullptr)) {
        return base.cowgit_root;
    }
    return resolve_cowgit_root(probe, explicit_store_dir, nullptr, true);
}

bool resolve_mcp_entry(const std::string &id_or_path,
                       const std::string &base_repo,
                       const std::string &explicit_store_dir,
                       fs::path *cg_root_out,
                       StoreEntry *entry_out,
                       std::string *err_out) {
    std::error_code ec;
    std::vector<fs::path> candidates;
    if (!base_repo.empty()) {
        BaseRepoInfo base;
        if (detect_base_repo(base_repo, explicit_store_dir, &base, nullptr)) {
            candidates.push_back(base.cowgit_root);
        }
        candidates.push_back(resolve_cowgit_root(base_repo, explicit_store_dir, nullptr, true));
        candidates.push_back(resolve_cowgit_root(base_repo, explicit_store_dir, nullptr, false));
    }
    if (fs::exists(id_or_path, ec)) {
        const fs::path p = normalize_abs_path(id_or_path);
        candidates.push_back(resolve_cowgit_root(p, explicit_store_dir, nullptr, true));
        candidates.push_back(resolve_cowgit_root(p, explicit_store_dir, nullptr, false));
    }
    const fs::path cwd = normalize_abs_path(fs::current_path(ec));
    candidates.push_back(resolve_cowgit_root(cwd, explicit_store_dir, nullptr, true));
    candidates.push_back(resolve_cowgit_root(cwd, explicit_store_dir, nullptr, false));
    candidates.push_back(cwd / kCowgitDirName);

    for (const auto &cg : candidates) {
        if (cg.empty()) continue;
        if (find_registry_entry(cg, id_or_path, entry_out)) {
            if (cg_root_out) *cg_root_out = cg;
            return true;
        }
    }
    if (err_out) *err_out = "cowgit entry not found: " + id_or_path;
    return false;
}

std::string make_tool_result(const std::string &payload_json, bool is_error) {
    return "{\"content\":[{\"type\":\"text\",\"text\":" + json::quote(payload_json) +
           "}],\"isError\":" + (is_error ? "true" : "false") + "}";
}

struct McpErrorClassification {
    const char *error_code;
    const char *recovery_policy;
    const char *suggested_action;
    const char *hint;
};

std::string to_lower_ascii(std::string s) {
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string make_structured_error_result(const char *error_code,
                                         const std::string &err,
                                         const char *recovery_policy,
                                         const char *suggested_action,
                                         const std::string &hint,
                                         const std::string &extra_json_fields = "") {
    std::ostringstream os;
    os << "{\"ok\":false,\"error\":" << json::quote(err)
       << ",\"error_code\":" << json::quote(error_code)
       << ",\"recovery_policy\":" << json::quote(recovery_policy)
       << ",\"suggested_action\":" << json::quote(suggested_action);
    if (!hint.empty()) {
        os << ",\"hint\":" << json::quote(hint);
    }
    if (!extra_json_fields.empty()) {
        os << "," << extra_json_fields;
    }
    os << "}";
    return make_tool_result(os.str(), true);
}

McpErrorClassification classify_mcp_runtime_error(const std::string &err) {
    const std::string low = to_lower_ascii(err);
    if (low.find("not found") != std::string::npos ||
        low.find("no such") != std::string::npos ||
        low.find("not registered") != std::string::npos ||
        low.find("unknown sandbox") != std::string::npos ||
        low.find("unknown worktree") != std::string::npos) {
        return {"ERR_NOT_FOUND", "auto_retry", "call_sandbox_list_or_worktree_list",
                "Call sandbox_list or worktree_list with base_repo to recover active IDs."};
    }
    if (low.find("plyfs-fuse-overlay") != std::string::npos ||
        (low.find("exec ") != std::string::npos && low.find("no such file or directory") != std::string::npos)) {
        return {
            "ERR_BINARY_NOT_FOUND",
            "ask_user",
            "install_plyfs_runtime_binary",
            "Required PlyFS mount helper binary (e.g. plyfs-fuse-overlay) was not found. "
            "Ask the user to install PlyFS v0.6.0+ or verify PATH."
        };
    }
    if (low.find("not a git repository") != std::string::npos ||
        low.find("git repository") != std::string::npos ||
        low.find("base_repo") != std::string::npos) {
        return {"ERR_REPO_NOT_FOUND", "auto_retry", "pass_absolute_base_repo",
                "Pass the absolute path to the Git repository as base_repo."};
    }
    if (low.find("quarantine") != std::string::npos ||
        low.find("winfsp") != std::string::npos ||
        low.find("dokan") != std::string::npos ||
        low.find("fuse3") != std::string::npos ||
        low.find("fusermount") != std::string::npos ||
        low.find("driver") != std::string::npos ||
        low.find("not installed") != std::string::npos ||
        low.find("not ready") != std::string::npos ||
        low.find("frontend") != std::string::npos) {
        return {"ERR_DRIVER_UNAVAILABLE", "ask_user", "check_doctor_or_install_driver",
                "Run cowgit_doctor to inspect available_frontends. Do NOT silently install OS drivers; "
                "on Windows suggest 'irm https://ply-labs.github.io/install-full.ps1 | iex' and ask the user, "
                "or fall back to native Git for routine edits."};
    }
    if (low.find("already exists") != std::string::npos) {
        return {"ERR_INVALID_ARGUMENT", "auto_retry", "fix_arguments",
                "Choose a distinct branch/name or pass create_branch=false."};
    }
    return {"ERR_ENGINE_FAILURE", "abort_and_report", "run_cowgit_doctor_and_report",
            "Stop retrying and do NOT run rm -rf on the mountpoint. Run cowgit_doctor and report the error to the user."};
}

std::string make_classified_error_result(const std::string &err) {
    const auto c = classify_mcp_runtime_error(err);
    return make_structured_error_result(c.error_code, err, c.recovery_policy, c.suggested_action, c.hint);
}

std::string make_unmount_error_result(const std::string &err, const fs::path &mp) {
    const auto holders = engine_list_lock_holders(mp);
    if (!holders.empty()) {
        std::ostringstream extra;
        extra << "\"blocking_processes\":[";
        for (std::size_t i = 0; i < holders.size(); ++i) {
            if (i > 0) extra << ",";
            extra << "{\"pid\":" << holders[i].pid
                  << ",\"app\":" << json::quote(holders[i].app_name) << "}";
        }
        extra << "]";
        return make_structured_error_result(
            "ERR_MOUNT_LOCKED", err,
            "auto_retry_if_self_owned_else_ask_user",
            "release_lock_and_retry",
            "If the blocking PID is your own shell/subprocess, cd out or close it and retry; "
            "NEVER kill user-owned processes—ask the user to close them.",
            extra.str());
    }
    return make_structured_error_result(
        "ERR_UNMOUNT_FAILED", err,
        "abort_and_report",
        "run_cowgit_doctor_and_report",
        "Do NOT run rm -rf on the mountpoint. Run cowgit_doctor or 'cowgit recover --cleanup-only' after confirming no process holds the mount.");
}

std::string resolve_plyfs_cli_binary() {
    if (const char *env_bin = std::getenv("PLYFS_BIN"); env_bin && *env_bin) {
        return std::string(env_bin);
    }
    const fs::path self = current_executable_path();
    if (!self.empty()) {
        std::error_code ec;
#ifdef _WIN32
        const fs::path sibling = self.parent_path() / "plyfs.exe";
#else
        const fs::path sibling = self.parent_path() / "plyfs";
#endif
        if (fs::exists(sibling, ec)) {
            return sibling.string();
        }
    }
#ifdef _WIN32
    return "plyfs.exe";
#else
    return "plyfs";
#endif
}

std::string make_plyfs_cli_error_result(const std::string &subcmd, const ProcessResult &proc) {
    std::string combined = proc.stderr_str;
    if (combined.empty()) combined = proc.stdout_str;
    while (!combined.empty() && (combined.back() == '\n' || combined.back() == '\r' || combined.back() == ' ')) {
        combined.pop_back();
    }
    if (combined.empty()) {
        combined = "plyfs " + subcmd + " exited with code " + std::to_string(proc.exit_code);
    }
    if (proc.timed_out) {
        return make_structured_error_result(
            "ERR_TIMEOUT", combined,
            "auto_retry", "retry_or_narrow_scope",
            "PlyFS CLI timed out while reading the image or remote URI. Retry once or verify the source path/network reachability.");
    }
    const std::string low = to_lower_ascii(combined);
    if (proc.exit_code == -1 || proc.exit_code == 127 ||
        low.find("not recognized") != std::string::npos ||
        low.find("not found next to") != std::string::npos ||
        (low.find("no such file or directory") != std::string::npos && low.find("plyfs") != std::string::npos)) {
        return make_structured_error_result(
            "ERR_BINARY_NOT_FOUND", combined,
            "ask_user", "install_plyfs_cli",
            "PlyFS CLI ('plyfs') was not found. Ask the user before installing: "
            "Windows 'irm https://ply-labs.github.io/install-full.ps1 | iex', Linux/macOS 'curl -fsSL https://ply-labs.github.io/install.sh | sh'.");
    }
    if (low.find("install-full.ps1") != std::string::npos ||
        low.find("plugins-gpl") != std::string::npos ||
        low.find("dwarfs-backend") != std::string::npos ||
        low.find("fuse2fs") != std::string::npos ||
        low.find("ntfs-backend") != std::string::npos ||
        low.find("full-gpl") != std::string::npos) {
        return make_structured_error_result(
            "ERR_EDITION_GPL_REQUIRED", combined,
            "ask_user", "suggest_full_gpl_install",
            "This format requires an optional GPL/LGPL plugin. Do NOT install silently; "
            "suggest 'irm https://ply-labs.github.io/install-full.ps1 | iex' (Windows) and ask the user.");
    }
    if (low.find("not found") != std::string::npos ||
        low.find("no such file") != std::string::npos ||
        low.find("cannot open") != std::string::npos ||
        low.find("does not exist") != std::string::npos) {
        return make_structured_error_result(
            "ERR_NOT_FOUND", combined,
            "auto_retry", "verify_image_or_inner_path",
            "Verify the image file path or call plyfs_ls to check inner paths.");
    }
    return make_classified_error_result(combined);
}

std::string truncate_output_bounded(const std::string &text,
                                    std::size_t limit,
                                    bool *truncated_out) {
    if (text.size() <= limit) {
        if (truncated_out) *truncated_out = false;
        return text;
    }
    if (truncated_out) *truncated_out = true;
    return text.substr(0, limit) + "\n... [truncated]";
}

bool create_mcp_sandbox(const std::string &base_repo,
                        const std::string &name,
                        const std::string &frontend,
                        bool include_dirty,
                        const std::string &explicit_store_dir,
                        fs::path *cg_root_out,
                        StoreEntry *entry_out,
                        std::string *err_out,
                        const std::string &upper_mode = "") {
    const fs::path base_p = base_repo.empty() ? fs::current_path() : fs::path(base_repo);
    BaseRepoInfo base;
    if (!detect_base_repo(base_p, explicit_store_dir, &base, err_out)) {
        return false;
    }
    if (!ensure_cowgit_root(base.cowgit_root, false, err_out)) {
        return false;
    }
    const std::string repo_slug = sanitize_slug(base.repo_root.filename().string(), "repo");
    const std::string sb_slug = sanitize_slug(name.empty() ? "agent" : name, "agent");
    const std::string id = repo_slug + "__" + sb_slug + "-" + generate_short_id(repo_slug + sb_slug);
    const fs::path sb_store = base.cowgit_root / "sandboxes" / id;
    const RepoCowgitConfig rcfg = load_repo_config(base.repo_root);
    fs::path view_dir;
    if (!resolve_entry_mount_point(base.repo_root, sb_store / "view", rcfg, id, "", &view_dir, err_out)) {
        return false;
    }
    const fs::path git_dir = sb_store / ".git";
    const fs::path cow_dir = sb_store / "cow";
    const fs::path snaps_dir = sb_store / "snapshots";
    const fs::path meta_dir = sb_store / "meta";

    std::error_code ec;
    fs::create_directories(cow_dir, ec);
    fs::create_directories(snaps_dir, ec);
    fs::create_directories(meta_dir, ec);

    const std::string resolved_frontend =
        (frontend.empty() || frontend == "auto") ? default_platform_frontend() : frontend;
#ifdef _WIN32
    const bool disable_symlinks = (resolved_frontend == "winfsp");
#else
    const bool disable_symlinks = false;
#endif
    if (!init_sandbox_git_dir(base, git_dir, base.cowgit_root / "cache", include_dirty,
                              err_out, disable_symlinks)) {
        fs::remove_all(sb_store, ec);
        return false;
    }

    StoreEntry e;
    e.kind = EntryKind::Sandbox;
    e.id = id;
    e.name = sb_slug;
    e.base_repo = to_generic_string(base.repo_root);
    e.store_dir_abs = to_generic_string(sb_store);
    e.store_dir_rel = to_generic_string(fs::relative(sb_store, base.cowgit_root, ec));
    e.mount_point_abs = to_generic_string(view_dir);
    e.mount_point_rel = to_generic_string(fs::relative(view_dir, base.cowgit_root, ec));
    e.git_dir_abs = to_generic_string(git_dir);
    e.cow_dir_abs = to_generic_string(cow_dir);
    e.snapshots_dir_abs = to_generic_string(snaps_dir);
    e.meta_dir_abs = to_generic_string(meta_dir);
    e.branch = base.head_branch;
    e.base_commit = base.head_commit;
    e.frontend = resolved_frontend;
    WorkspaceConfig wcfg;
    const bool has_wcfg = load_workspace_config(base.cowgit_root, &wcfg);
    const std::string eff_upper_cfg = !rcfg.upper_mode.empty() ? rcfg.upper_mode : (has_wcfg ? wcfg.default_upper : "");
    e.upper_backend = resolve_upper_backend(upper_mode, eff_upper_cfg, resolved_frontend);
    e.include_dirty = include_dirty;
    e.env_submounts = rcfg.env_submounts;
    const ProfileDetectionResult prof = detect_ecosystem_profiles(base.repo_root, false);
    if (!prof.scratch_paths.empty()) {
        e.scratch_submounts = materialize_scratch_submounts(prof.scratch_paths, sb_store);
    }
    if (!has_wcfg || wcfg.auto_env) {
        const auto matches = resolve_auto_env_matches(base.repo_root, "", "", false);
        for (const auto &m : matches) {
            if (!m.matched || m.source_path.empty() || m.mount_target.empty()) continue;
            const std::string prefix = m.mount_target + "=";
            bool exists_already = false;
            for (const auto &s : e.env_submounts) {
                if (s.rfind(prefix, 0) == 0) { exists_already = true; break; }
            }
            if (!exists_already) e.env_submounts.push_back(prefix + m.source_path);
        }
    }
    append_submounts_to_git_exclude(git_dir, e.env_submounts);
    write_entry_state(e);

    MountOptions mopts;
    mopts.frontend = frontend.empty() ? "auto" : frontend;
    mopts.upper_backend = e.upper_backend;
    mopts.base_is_managed_repo = (base.kind == BaseRepoKind::ManagedCowgit);
    if (mopts.base_is_managed_repo) {
        mopts.base_repo_cow_dir = base.managed_entry.cow_dir_abs;
    }
    if (!engine_mount(e, mopts, err_out)) {
        cleanup_external_mountpoint(e);
        fs::remove_all(sb_store, ec);
        return false;
    }
    upsert_registry_entry(base.cowgit_root, e);
    if (cg_root_out) *cg_root_out = base.cowgit_root;
    if (entry_out) *entry_out = std::move(e);
    return true;
}

std::string handle_tool_call(const std::string &tool_name,
                             const std::string &args_json,
                             const std::string &explicit_store_dir) {
    if (tool_name == "plyfs_doctor") {
        bool want_json = true;
        json::get_bool(args_json, "json", &want_json);
        const std::string bin = resolve_plyfs_cli_binary();
        std::vector<std::string> argv = {bin, "doctor"};
        if (want_json) argv.push_back("--json");
        const ProcessResult proc = run_process(argv, {}, 30000);
        if (proc.exit_code != 0) {
            return make_plyfs_cli_error_result("doctor", proc);
        }
        bool trunc = false;
        const std::string out_s = truncate_output_bounded(proc.stdout_str, 32768, &trunc);
        std::ostringstream os;
        os << "{\"ok\":true,\"plyfs_bin\":" << json::quote(bin)
           << ",\"output\":" << json::quote(out_s)
           << ",\"truncated\":" << (trunc ? "true" : "false") << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "plyfs_inspect") {
        std::string image;
        bool want_json = true;
        json::get_string(args_json, "image", &image);
        json::get_bool(args_json, "json", &want_json);
        if (image.empty()) {
            return make_structured_error_result(
                "ERR_INVALID_ARGUMENT", "missing required argument: image",
                "auto_retry", "fix_arguments",
                "Pass the path or URI of the image/archive to inspect.");
        }
        const std::string bin = resolve_plyfs_cli_binary();
        std::vector<std::string> argv = {bin, "inspect", image};
        if (want_json) argv.push_back("--json");
        const ProcessResult proc = run_process(argv, {}, 30000);
        if (proc.exit_code != 0) {
            return make_plyfs_cli_error_result("inspect", proc);
        }
        bool trunc = false;
        const std::string out_s = truncate_output_bounded(proc.stdout_str, 32768, &trunc);
        std::ostringstream os;
        os << "{\"ok\":true,\"image\":" << json::quote(image)
           << ",\"output\":" << json::quote(out_s)
           << ",\"truncated\":" << (trunc ? "true" : "false") << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "plyfs_ls") {
        std::string image;
        std::string inner_path = "/";
        long long max_out_i = 32768;
        json::get_string(args_json, "image", &image);
        json::get_string(args_json, "path", &inner_path);
        json::get_int64(args_json, "max_output_bytes", &max_out_i);
        if (inner_path.empty()) inner_path = "/";
        if (max_out_i < 256) max_out_i = 256;
        if (max_out_i > 65536) max_out_i = 65536;
        if (image.empty()) {
            return make_structured_error_result(
                "ERR_INVALID_ARGUMENT", "missing required argument: image",
                "auto_retry", "fix_arguments",
                "Pass the path or URI of the image/archive to list.");
        }
        const std::string bin = resolve_plyfs_cli_binary();
        const ProcessResult proc = run_process({bin, "ls", image, inner_path}, {}, 30000);
        if (proc.exit_code != 0) {
            return make_plyfs_cli_error_result("ls", proc);
        }
        bool trunc = false;
        const std::string out_s = truncate_output_bounded(proc.stdout_str, static_cast<std::size_t>(max_out_i), &trunc);
        std::ostringstream os;
        os << "{\"ok\":true,\"image\":" << json::quote(image)
           << ",\"path\":" << json::quote(inner_path)
           << ",\"output\":" << json::quote(out_s)
           << ",\"truncated\":" << (trunc ? "true" : "false") << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "plyfs_cat") {
        std::string image;
        std::string inner_path;
        long long max_bytes_i = 32768;
        json::get_string(args_json, "image", &image);
        json::get_string(args_json, "path", &inner_path);
        json::get_int64(args_json, "max_bytes", &max_bytes_i);
        if (max_bytes_i < 256) max_bytes_i = 256;
        if (max_bytes_i > 65536) max_bytes_i = 65536;
        if (image.empty() || inner_path.empty()) {
            return make_structured_error_result(
                "ERR_INVALID_ARGUMENT", "plyfs_cat requires both 'image' and 'path'",
                "auto_retry", "fix_arguments",
                "Pass 'image' and inner file 'path' (use plyfs_ls first to discover paths).");
        }
        const std::string bin = resolve_plyfs_cli_binary();
        const ProcessResult proc = run_process({bin, "cat", image, inner_path}, {}, 30000);
        if (proc.exit_code != 0) {
            return make_plyfs_cli_error_result("cat", proc);
        }
        bool trunc = false;
        const std::string content = truncate_output_bounded(proc.stdout_str, static_cast<std::size_t>(max_bytes_i), &trunc);
        std::ostringstream os;
        os << "{\"ok\":true,\"image\":" << json::quote(image)
           << ",\"path\":" << json::quote(inner_path)
           << ",\"bytes\":" << proc.stdout_str.size()
           << ",\"truncated\":" << (trunc ? "true" : "false")
           << ",\"content\":" << json::quote(content) << "}";
        return make_tool_result(os.str(), false);
    }


    if (tool_name == "plaza_claim" || tool_name == "plaza_release" ||
        tool_name == "plaza_status" || tool_name == "plaza_post") {
        std::string base_repo;
        json::get_string(args_json, "base_repo", &base_repo);
        const fs::path cg_root = resolve_store_root_for_list(base_repo, explicit_store_dir);
        std::string out_json, perr;
        bool ok = false;
        if (tool_name == "plaza_claim") {
            std::string agent, worktree_id, summary;
            std::vector<std::string> scope;
            long long ttl = 3600;
            bool force = false;
            json::get_string(args_json, "agent", &agent);
            json::get_string(args_json, "worktree_id", &worktree_id);
            json::get_string(args_json, "summary", &summary);
            json::get_string_array(args_json, "scope", &scope);
            json::get_int64(args_json, "ttl_sec", &ttl);
            json::get_bool(args_json, "force", &force);
            ok = plaza_claim_lease(cg_root, agent, worktree_id, scope, summary, ttl, force, &out_json, &perr);
        } else if (tool_name == "plaza_release") {
            std::string target;
            json::get_string(args_json, "target", &target);
            ok = plaza_release_lease(cg_root, target, &out_json, &perr);
        } else if (tool_name == "plaza_status") {
            long long limit = 20;
            json::get_int64(args_json, "limit", &limit);
            ok = plaza_get_status(cg_root, limit > 0 ? static_cast<std::size_t>(limit) : 20, &out_json, &perr);
        } else if (tool_name == "plaza_post") {
            std::string type, agent, worktree_id, summary;
            std::vector<std::string> scope;
            json::get_string(args_json, "type", &type);
            json::get_string(args_json, "agent", &agent);
            json::get_string(args_json, "worktree_id", &worktree_id);
            json::get_string(args_json, "summary", &summary);
            json::get_string_array(args_json, "scope", &scope);
            ok = plaza_post_message(cg_root, type, agent, worktree_id, summary, scope, &out_json, &perr);
        }
        if (!out_json.empty()) {
            return make_tool_result(out_json, !ok);
        }
        return make_structured_error_result("ERR_PLAZA", perr, "auto_retry", "check_arguments", "Verify plaza tool arguments.");
    }

    if (tool_name == "env_status_du") {
        std::string base_repo;
        json::get_string(args_json, "base_repo", &base_repo);
        const fs::path cg_root = resolve_store_root_for_list(base_repo, explicit_store_dir);
        std::vector<StoreEntry> entries;
        load_registry(cg_root, &entries);
        auto dir_size = [](const fs::path &dir) -> std::uint64_t {
            std::uint64_t bytes = 0;
            std::error_code ec;
            if (dir.empty() || !fs::exists(dir, ec)) return 0;
            for (fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end;
                 it != end; it.increment(ec)) {
                if (ec) { ec.clear(); continue; }
                if (it->is_regular_file(ec)) {
                    auto sz = it->file_size(ec);
                    if (!ec) bytes += static_cast<std::uint64_t>(sz);
                }
            }
            return bytes;
        };
        std::uint64_t total_upper = 0, total_scratch = 0;
        std::ostringstream os;
        os << "{\"ok\":true,\"entries\":[";
        for (std::size_t i = 0; i < entries.size(); ++i) {
            const auto &e = entries[i];
            const std::uint64_t ub = dir_size(path_from_utf8(e.cow_dir_abs));
            std::uint64_t sb = 0;
            for (const auto &spec : e.scratch_submounts) {
                const auto eq = spec.find('=');
                if (eq != std::string::npos && eq + 1 < spec.size()) {
                    sb += dir_size(path_from_utf8(spec.substr(eq + 1)));
                }
            }
            if (!e.store_dir_abs.empty()) {
                sb += dir_size(path_from_utf8(e.store_dir_abs) / "scratch");
            }
            total_upper += ub;
            total_scratch += sb;
            if (i > 0) os << ",";
            os << "{\"id\":" << json::quote(e.id)
               << ",\"kind\":" << json::quote(entry_kind_name(e.kind))
               << ",\"upper_bytes\":" << ub
               << ",\"scratch_bytes\":" << sb << "}";
        }
        constexpr std::uint64_t kSoftQuotaBytes = 50ULL * 1024ULL * 1024ULL * 1024ULL;
        const bool quota_exceeded = (total_upper + total_scratch) >= kSoftQuotaBytes;
        os << "],\"total_upper_bytes\":" << total_upper
           << ",\"total_scratch_bytes\":" << total_scratch
           << ",\"total_bytes\":" << (total_upper + total_scratch)
           << ",\"soft_quota_bytes\":" << kSoftQuotaBytes
           << ",\"quota_warning\":" << (quota_exceeded ? "true" : "false") << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "env_park" || tool_name == "env_wake" ||
        tool_name == "env_npm_ci" || tool_name == "env_dedup") {
        auto resolve_env_bin = []() -> std::string {
            std::error_code ec;
            const fs::path exe = current_executable_path();
            if (!exe.empty()) {
#ifdef _WIN32
                const fs::path sibling = exe.parent_path() / "plyfs-env.exe";
#else
                const fs::path sibling = exe.parent_path() / "plyfs-env";
#endif
                if (fs::is_regular_file(sibling, ec)) return to_generic_string(sibling);
            }
            return "plyfs-env";
        };
        const std::string env_bin = resolve_env_bin();
        long long timeout_ms = (tool_name == "env_npm_ci") ? 180000 : 120000;
        json::get_int64(args_json, "timeout_ms", &timeout_ms);
        if (timeout_ms < 1000) timeout_ms = 1000;
        if (timeout_ms > 600000) timeout_ms = 600000;

        std::vector<std::string> argv = {env_bin};
        std::string cwd;
        if (tool_name == "env_park" || tool_name == "env_wake") {
            std::string target_path;
            json::get_string(args_json, "path", &target_path);
            if (target_path.empty()) {
                return make_structured_error_result("ERR_INVALID_ARGUMENT", "path is required", "auto_retry", "pass_path", "Pass the directory path to park/wake.");
            }
            argv.push_back(tool_name == "env_park" ? "park" : "wake");
            argv.push_back(target_path);
        } else if (tool_name == "env_npm_ci") {
            json::get_string(args_json, "cwd", &cwd);
            argv.push_back("npm");
            argv.push_back("ci");
        } else if (tool_name == "env_dedup") {
            std::string target_path;
            bool dry_run = false;
            json::get_string(args_json, "path", &target_path);
            json::get_bool(args_json, "dry_run", &dry_run);
            if (target_path.empty()) {
                return make_structured_error_result("ERR_INVALID_ARGUMENT", "path is required", "auto_retry", "pass_path", "Pass the directory path to dedup.");
            }
            argv.push_back("dedup");
            if (dry_run) argv.push_back("--dry-run");
            argv.push_back(target_path);
        }
        const ProcessResult proc = run_process(argv, cwd, static_cast<int>(timeout_ms));
        bool trunc_out = false, trunc_err = false;
        const std::string out_s = truncate_output_bounded(proc.stdout_str, 16384, &trunc_out);
        const std::string err_s = truncate_output_bounded(proc.stderr_str, 8192, &trunc_err);
        std::ostringstream os;
        os << "{\"ok\":" << (proc.exit_code == 0 ? "true" : "false")
           << ",\"tool\":" << json::quote(tool_name)
           << ",\"exit_code\":" << proc.exit_code
           << ",\"stdout\":" << json::quote(out_s)
           << ",\"stderr\":" << json::quote(err_s) << "}";
        return make_tool_result(os.str(), proc.exit_code != 0);
    }

    if (tool_name == "env_status") {
        std::string base_repo;
        json::get_string(args_json, "base_repo", &base_repo);
        std::error_code ec;
        const fs::path repo_probe = base_repo.empty() ? fs::current_path(ec) : normalize_abs_path(fs::path(base_repo));
        const fs::path env_tool = resolve_env_tool_script();
        const fs::path home_dir = get_user_home_dir();
        const fs::path env_store = home_dir.empty() ? fs::path() : (home_dir / ".plyfs" / "store" / "env");
        const bool store_exists = !env_store.empty() && fs::is_directory(env_store, ec);

        std::size_t cached_entries = 0;
        if (store_exists) {
            for (const auto &it : fs::directory_iterator(env_store, ec)) {
                if (ec) break;
                const std::string fname = it.path().filename().string();
                if (!fname.empty() && fname[0] != '.') ++cached_entries;
            }
        }

        static const char *kHeavyDirs[] = {
            "node_modules", ".venv", "venv", "target", "vendor", ".gradle", "build"
        };
        std::vector<std::string> heavy_deps;
        if (!repo_probe.empty() && fs::is_directory(repo_probe, ec)) {
            for (const char *d : kHeavyDirs) {
                std::error_code dec;
                if (fs::is_directory(repo_probe / d, dec)) {
                    heavy_deps.emplace_back(d);
                }
            }
        }

        std::string rec_action = "ready";
        std::string hint = "No heavy dependency directories detected in base_repo.";
        if (!heavy_deps.empty()) {
            if (!env_tool.empty() && cached_entries == 0) {
                rec_action = "suggest_env_capture";
                hint = "Heavy dependency directories detected with empty global env cache. "
                       "Use CowGit worktree/sandbox COW sharing, or ask the user before running 'cowgit env capture " +
                       heavy_deps[0] + "'.";
            } else if (cached_entries > 0) {
                rec_action = "use_cow_sharing";
                hint = "Global plyfs-env cache has entries; prefer CowGit sandbox/worktree COW sharing for instant isolated builds.";
            } else {
                rec_action = "install_or_locate_env_tool";
                hint = "Heavy dependency directories detected, but plyfs-env.py was not found (set PLYFS_ENV_TOOL or install PlyFS v0.6.0+).";
            }
        }

        std::ostringstream os;
        os << "{\"ok\":true"
           << ",\"env_tool_found\":" << (!env_tool.empty() ? "true" : "false")
           << ",\"env_tool_path\":" << json::quote(to_generic_string(env_tool))
           << ",\"env_store_dir\":" << json::quote(to_generic_string(env_store))
           << ",\"env_store_exists\":" << (store_exists ? "true" : "false")
           << ",\"cached_entries_count\":" << cached_entries
           << ",\"base_repo\":" << json::quote(to_generic_string(repo_probe))
           << ",\"heavy_deps\":[";
        for (std::size_t i = 0; i < heavy_deps.size(); ++i) {
            if (i > 0) os << ",";
            os << json::quote(heavy_deps[i]);
        }
        os << "],\"recommended_action\":" << json::quote(rec_action)
           << ",\"hint\":" << json::quote(hint) << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "workspace_env") {
        std::string dir_arg;
        json::get_string(args_json, "dir", &dir_arg);
        std::error_code ec;
        const fs::path probe = dir_arg.empty() ? normalize_abs_path(fs::current_path(ec)) : normalize_abs_path(dir_arg);
        bool found_ws = false;
        const fs::path cg_root = resolve_cowgit_root(probe, explicit_store_dir, &found_ws, true);
        WorkspaceConfig wcfg;
        if (!found_ws || !load_workspace_config(cg_root, &wcfg)) {
            return make_structured_error_result(
                "ERR_WORKSPACE_NOT_FOUND",
                "no CowGit workspace found at or above " + to_generic_string(probe),
                "ask_user", "init_workspace",
                "Call workspace_init on an empty directory first.");
        }
        const auto env_pairs = build_workspace_cache_env(cg_root, true);
        std::ostringstream os;
        os << "{\"ok\":true,\"workspace_dir\":" << json::quote(to_generic_string(cg_root.parent_path()))
           << ",\"cowgit_root\":" << json::quote(to_generic_string(cg_root))
           << ",\"llm_safety_audit\":" << (wcfg.llm_safety_audit ? "true" : "false")
           << ",\"env\":{";
        for (std::size_t i = 0; i < env_pairs.size(); ++i) {
            if (i > 0) os << ",";
            os << json::quote(env_pairs[i].first) << ":" << json::quote(env_pairs[i].second);
        }
        os << "}}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "env_audit_meta") {
        std::string target_path;
        std::string ws_arg;
        long long max_depth = 4;
        long long max_entries = 500;
        bool force = false;
        json::get_string(args_json, "path", &target_path);
        json::get_string(args_json, "workspace_dir", &ws_arg);
        json::get_int64(args_json, "max_depth", &max_depth);
        json::get_int64(args_json, "max_entries", &max_entries);
        json::get_bool(args_json, "force", &force);
        if (target_path.empty()) {
            return make_structured_error_result("ERR_INVALID_ARGUMENT", "missing required argument: path",
                                                "auto_retry", "fix_arguments", "Pass target directory path.");
        }
        const fs::path probe = ws_arg.empty() ? normalize_abs_path(target_path) : normalize_abs_path(ws_arg);
        bool found_ws = false;
        const fs::path cg_root = resolve_cowgit_root(probe, explicit_store_dir, &found_ws, true);
        WorkspaceConfig wcfg;
        const bool enabled = (found_ws && load_workspace_config(cg_root, &wcfg) && wcfg.llm_safety_audit);
        if (!enabled && !force) {
            return make_structured_error_result(
                "ERR_AUDIT_DISABLED",
                "LLM metadata safety audit is disabled by default (Dev Drive mode).",
                "ask_user", "enable_or_force_audit",
                "Enable via `cowgit workspace audit --enable` or pass force=true for a one-off metadata-only scan.");
        }
        std::error_code root_ec;
        const fs::path root_abs = normalize_abs_path(path_from_utf8(target_path));
        if (!fs::exists(root_abs, root_ec) || !fs::is_directory(root_abs, root_ec)) {
            return make_structured_error_result(
                "ERR_INVALID_ARGUMENT",
                "not a directory: " + to_generic_string(root_abs),
                "auto_retry", "fix_arguments",
                "Pass an existing directory path.");
        }
        const int depth_cap = static_cast<int>(max_depth > 0 ? max_depth : 4);
        const std::size_t entry_cap = static_cast<std::size_t>(max_entries > 0 ? max_entries : 500);
        struct AuditEntry {
            std::string rel;
            std::string type;
            std::uint64_t size_bytes;
            std::string mode;
            std::string mtime_utc;
        };
        std::vector<AuditEntry> entries;
        entries.reserve(std::min<std::size_t>(entry_cap, 256));
        bool truncated = false;

        auto fmt_mtime_utc = [](const fs::path &fp) -> std::string {
            std::error_code ec;
            const auto ft = fs::last_write_time(fp, ec);
            if (ec) return "";
            const auto sctp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
                ft - fs::file_time_type::clock::now() + std::chrono::system_clock::now());
            const std::time_t tt = std::chrono::system_clock::to_time_t(sctp);
            std::tm tm_utc{};
#ifdef _WIN32
            gmtime_s(&tm_utc, &tt);
#else
            gmtime_r(&tt, &tm_utc);
#endif
            char buf[32];
            if (std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0) return "";
            return std::string(buf);
        };

        auto fmt_octal_mode = [](fs::perms prm) -> std::string {
            const unsigned v = static_cast<unsigned>(prm) & 0777u;
            char buf[16];
            std::snprintf(buf, sizeof(buf), "0o%03o", v);
            return std::string(buf);
        };

        std::function<void(const fs::path &, const std::string &, int)> walk =
            [&](const fs::path &cur, const std::string &rel_prefix, int depth) {
                if (depth > depth_cap) return;
                if (entries.size() >= entry_cap) {
                    truncated = true;
                    return;
                }
                std::error_code it_ec;
                std::vector<fs::directory_entry> kids;
                for (const auto &de : fs::directory_iterator(cur, it_ec)) {
                    if (it_ec) break;
                    kids.push_back(de);
                }
                if (it_ec) return;
                std::sort(kids.begin(), kids.end(),
                          [](const fs::directory_entry &a, const fs::directory_entry &b) {
                              return a.path().filename().generic_string() < b.path().filename().generic_string();
                          });
                for (const auto &de : kids) {
                    if (entries.size() >= entry_cap) {
                        truncated = true;
                        return;
                    }
                    const std::string name = de.path().filename().generic_string();
                    const std::string rel = rel_prefix.empty() ? name : (rel_prefix + "/" + name);
                    std::error_code st_ec;
                    const fs::file_status st = fs::symlink_status(de.path(), st_ec);
                    if (st_ec) continue;
                    const bool is_link = fs::is_symlink(st);
                    const bool is_dir = !is_link && fs::is_directory(st);
                    std::uint64_t sz = 0;
                    if (!is_dir && !is_link) {
                        std::error_code sz_ec;
                        const auto fsz = fs::file_size(de.path(), sz_ec);
                        if (!sz_ec) sz = static_cast<std::uint64_t>(fsz);
                    }
                    entries.push_back(AuditEntry{
                        rel,
                        is_link ? "symlink" : (is_dir ? "dir" : "file"),
                        sz,
                        fmt_octal_mode(st.permissions()),
                        fmt_mtime_utc(de.path())
                    });
                    if (is_dir && depth < depth_cap) {
                        walk(de.path(), rel, depth + 1);
                    }
                }
            };

        walk(root_abs, "", 1);

        std::ostringstream os;
        os << "{\"ok\":true"
           << ",\"root\":" << json::quote(to_generic_string(root_abs))
           << ",\"content_read\":false"
           << ",\"engine\":\"native_cpp17\""
           << ",\"entry_count\":" << entries.size()
           << ",\"truncated\":" << (truncated ? "true" : "false")
           << ",\"entries\":[";
        for (std::size_t i = 0; i < entries.size(); ++i) {
            if (i > 0) os << ",";
            os << "{\"path\":" << json::quote(entries[i].rel)
               << ",\"type\":" << json::quote(entries[i].type)
               << ",\"size_bytes\":" << entries[i].size_bytes
               << ",\"mode\":" << json::quote(entries[i].mode)
               << ",\"mtime_utc\":" << json::quote(entries[i].mtime_utc) << "}";
        }
        os << "],\"expected_policy_schema\":{\"seal\":[\"<rel_path>\"],\"scratch\":[\"<rel_path>\"],\"exclude\":[\"<rel_path>\"]}}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "workspace_init") {
        std::string dir_str;
        bool force = false;
        bool auto_env = true;
        std::string default_upper;
        json::get_string(args_json, "dir", &dir_str);
        json::get_bool(args_json, "force", &force);
        json::get_bool(args_json, "auto_env", &auto_env);
        json::get_string(args_json, "default_upper", &default_upper);
        if (dir_str.empty()) {
            return make_structured_error_result("ERR_INVALID_ARGUMENT", "dir is required", "auto_retry", "pass_dir", "Pass an empty or new directory path as dir.");
        }
        std::error_code ec;
        const fs::path ws_dir = normalize_abs_path(path_from_utf8(dir_str));
        if (fs::exists(ws_dir, ec)) {
            if (!fs::is_directory(ws_dir, ec)) {
                return make_structured_error_result("ERR_INVALID_ARGUMENT", "target path exists and is not a directory", "auto_retry", "choose_empty_dir", "Choose an empty directory path.");
            }
            if (!force) {
                bool has_other = false;
                for (const auto &it : fs::directory_iterator(ws_dir, ec)) {
                    const std::string fn = it.path().filename().string();
                    if (fn != kCowgitDirName && fn != kEscapeHatchFileName) { has_other = true; break; }
                }
                if (has_other) {
                    return make_structured_error_result("ERR_DIR_NOT_EMPTY", "target directory is not empty (pass force=true to override)", "user_action", "choose_empty_dir_or_force", "Use an empty directory for managed workspace init or pass force=true.");
                }
            }
        } else {
            fs::create_directories(ws_dir, ec);
            if (ec) {
                return make_structured_error_result("ERR_IO", "failed to create workspace directory: " + ec.message(), "abort_and_report", "check_permissions", "Verify directory path permissions.");
            }
        }
        const fs::path cg_root = ws_dir / kCowgitDirName;
        std::string err;
        if (!ensure_cowgit_root(cg_root, true, &err)) {
            return make_classified_error_result(err);
        }
        WorkspaceConfig wcfg;
        load_workspace_config(cg_root, &wcfg);
        wcfg.auto_env = auto_env;
        if (!default_upper.empty()) wcfg.default_upper = default_upper;
        if (!save_workspace_config(cg_root, wcfg, &err)) {
            return make_classified_error_result(err);
        }
        write_workspace_escape_hatch(ws_dir, cg_root, &err);
        std::ostringstream os;
        os << "{\"ok\":true"
           << ",\"workspace_dir\":" << json::quote(to_generic_string(ws_dir))
           << ",\"cowgit_root\":" << json::quote(to_generic_string(cg_root))
           << ",\"escape_hatch\":" << json::quote(to_generic_string(ws_dir / kEscapeHatchFileName))
           << ",\"auto_env\":" << (wcfg.auto_env ? "true" : "false")
           << ",\"env_format\":" << json::quote(wcfg.env_format)
           << ",\"default_upper\":" << json::quote(wcfg.default_upper) << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "env_inspect") {
        std::string base_repo;
        json::get_string(args_json, "base_repo", &base_repo);
        std::error_code ec;
        const fs::path repo_probe = base_repo.empty() ? fs::current_path(ec) : normalize_abs_path(path_from_utf8(base_repo));
        const ProfileDetectionResult prof = detect_ecosystem_profiles(repo_probe, false);
        std::ostringstream os;
        os << "{\"ok\":true,\"base_repo\":" << json::quote(to_generic_string(repo_probe))
           << ",\"matched_profiles\":" << json::string_array(prof.matched_profiles)
           << ",\"scratch_paths\":" << json::string_array(prof.scratch_paths)
           << ",\"env_bindings\":[";
        for (std::size_t i = 0; i < prof.env_bindings.size(); ++i) {
            if (i > 0) os << ",";
            const auto &b = prof.env_bindings[i];
            os << "{\"profile\":" << json::quote(b.profile_name)
               << ",\"lockfile\":" << json::quote(b.lockfile)
               << ",\"mount_target\":" << json::quote(b.mount_target)
               << ",\"lockfile_present\":" << (b.lockfile_present ? "true" : "false") << "}";
        }
        os << "]}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "env_resolve") {
        std::string base_repo;
        std::string git_ref;
        json::get_string(args_json, "base_repo", &base_repo);
        json::get_string(args_json, "git_ref", &git_ref);
        std::error_code ec;
        const fs::path repo_probe = base_repo.empty() ? fs::current_path(ec) : normalize_abs_path(path_from_utf8(base_repo));
        std::string common_git;
        BaseRepoInfo base;
        if (!git_ref.empty() && detect_base_repo(repo_probe, explicit_store_dir, &base, nullptr)) {
            common_git = to_generic_string(base.common_git_dir);
        }
        const auto matches = resolve_auto_env_matches(repo_probe, common_git, git_ref, false);
        std::ostringstream os;
        os << "{\"ok\":true,\"base_repo\":" << json::quote(to_generic_string(repo_probe))
           << ",\"env_store\":" << json::quote(to_generic_string(default_env_store_root()))
           << ",\"matches\":[";
        for (std::size_t i = 0; i < matches.size(); ++i) {
            if (i > 0) os << ",";
            const auto &m = matches[i];
            os << "{\"profile\":" << json::quote(m.profile_name)
               << ",\"lockfile\":" << json::quote(m.lockfile)
               << ",\"lockfile_sha256\":" << json::quote(m.lockfile_sha256)
               << ",\"mount_target\":" << json::quote(m.mount_target)
               << ",\"matched\":" << (m.matched ? "true" : "false")
               << ",\"source_path\":" << json::quote(m.source_path)
               << ",\"env_name\":" << json::quote(m.env_name) << "}";
        }
        os << "]}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "env_capture") {
        std::string target_path;
        std::string lockfile;
        std::string env_name;
        long long timeout_ms = 180000;
        json::get_string(args_json, "path", &target_path);
        json::get_string(args_json, "lockfile", &lockfile);
        json::get_string(args_json, "name", &env_name);
        json::get_int64(args_json, "timeout_ms", &timeout_ms);
        if (target_path.empty()) {
            return make_structured_error_result("ERR_INVALID_ARGUMENT", "path is required", "auto_retry", "pass_path", "Pass the dependency directory path to capture.");
        }
        const fs::path env_tool = resolve_env_tool_script();
        if (env_tool.empty()) {
            return make_structured_error_result("ERR_BINARY_NOT_FOUND", "plyfs-env.py not found", "ask_user", "locate_plyfs_env", "Set PLYFS_ENV_TOOL or ensure tools/plyfs-env.py is installed.");
        }
        std::vector<std::string> argv = {"python3", to_generic_string(env_tool), "seal", target_path};
        if (!lockfile.empty()) { argv.push_back("--lockfile"); argv.push_back(lockfile); }
        if (!env_name.empty()) { argv.push_back("--name"); argv.push_back(env_name); }
        const ProcessResult proc = run_process(argv, {}, static_cast<int>(timeout_ms));
        bool trunc_out = false, trunc_err = false;
        std::ostringstream os;
        os << "{\"ok\":" << (proc.exit_code == 0 ? "true" : "false")
           << ",\"exit_code\":" << proc.exit_code
           << ",\"stdout\":" << json::quote(truncate_output_bounded(proc.stdout_str, 16384, &trunc_out))
           << ",\"stderr\":" << json::quote(truncate_output_bounded(proc.stderr_str, 8192, &trunc_err)) << "}";
        return make_tool_result(os.str(), proc.exit_code != 0);
    }

    if (tool_name == "salvage" || tool_name == "restore") {
        std::string target;
        json::get_string(args_json, "target", &target);
        if (target.empty()) {
            return make_structured_error_result("ERR_INVALID_ARGUMENT", "target is required", "auto_retry", "pass_target", "Pass the entry ID or mount path.");
        }
        const fs::path self_exe = current_executable_path();
        const std::string cowgit_bin = self_exe.empty() ? "cowgit" : to_generic_string(self_exe);
        std::vector<std::string> argv = {cowgit_bin};
        if (tool_name == "salvage") {
            std::string out_dir, base_repo;
            json::get_string(args_json, "out_dir", &out_dir);
            json::get_string(args_json, "base_repo", &base_repo);
            if (out_dir.empty()) {
                return make_structured_error_result("ERR_INVALID_ARGUMENT", "out_dir is required", "auto_retry", "pass_out_dir", "Pass a destination plain directory as out_dir.");
            }
            argv.push_back("salvage");
            argv.push_back(target);
            argv.push_back(out_dir);
            if (!base_repo.empty()) { argv.push_back("--repo"); argv.push_back(base_repo); }
        } else {
            bool keep_store = false;
            json::get_bool(args_json, "keep_store", &keep_store);
            argv.push_back("restore");
            argv.push_back(target);
            if (keep_store) argv.push_back("--keep-store");
        }
        const ProcessResult proc = run_process(argv, {}, 120000);
        bool trunc_out = false, trunc_err = false;
        std::ostringstream os;
        os << "{\"ok\":" << (proc.exit_code == 0 ? "true" : "false")
           << ",\"tool\":" << json::quote(tool_name)
           << ",\"exit_code\":" << proc.exit_code
           << ",\"stdout\":" << json::quote(truncate_output_bounded(proc.stdout_str, 16384, &trunc_out))
           << ",\"stderr\":" << json::quote(truncate_output_bounded(proc.stderr_str, 8192, &trunc_err)) << "}";
        return make_tool_result(os.str(), proc.exit_code != 0);
    }

    if (tool_name == "cowgit_doctor") {
        std::string base_repo;
        json::get_string(args_json, "base_repo", &base_repo);
        auto git_res = run_process({"git", "--version"});
        const bool git_ok = (git_res.exit_code == 0);
        std::string git_ver = git_ok ? git_res.stdout_str : "not found";
        while (!git_ver.empty() && (git_ver.back() == '\n' || git_ver.back() == '\r' || git_ver.back() == ' ')) {
            git_ver.pop_back();
        }
        const EngineDoctorInfo eng = engine_doctor();
        const fs::path cg_root = resolve_store_root_for_list(base_repo, explicit_store_dir);
        std::vector<StoreEntry> entries;
        load_registry(cg_root, &entries);
        const DokanQuarantineInfo q = engine_check_dokan_quarantine(cg_root, entries);
        std::size_t sb_count = 0, wt_count = 0, active_mounts = 0;
        for (const auto &e : entries) {
            if (e.kind == EntryKind::Sandbox) ++sb_count;
            else if (e.kind == EntryKind::Worktree) ++wt_count;
            if (engine_status(e).mounted) ++active_mounts;
        }
        std::ostringstream os;
        os << "{\"ok\":" << ((git_ok && eng.ready) ? "true" : "false")
           << ",\"version\":" << json::quote(COWGIT_VERSION_STRING)
           << ",\"platform\":" << json::quote(eng.platform)
           << ",\"git_ok\":" << (git_ok ? "true" : "false")
           << ",\"git_version\":" << json::quote(git_ver)
           << ",\"engine_ready\":" << (eng.ready ? "true" : "false")
           << ",\"default_frontend\":" << json::quote(eng.default_frontend)
           << ",\"available_frontends\":" << json::string_array(eng.available_frontends)
           << ",\"engine_detail\":" << json::quote(eng.detail)
           << ",\"dokan_quarantined\":" << (q.tripped ? "true" : "false")
           << ",\"cowgit_root\":" << json::quote(to_generic_string(cg_root))
           << ",\"sandbox_count\":" << sb_count
           << ",\"worktree_count\":" << wt_count
           << ",\"active_mounts\":" << active_mounts << "}";
        return make_tool_result(os.str(), !(git_ok && eng.ready));
    }

    if (tool_name == "sandbox_exec") {
        std::string command;
        std::vector<std::string> argv;
        std::string sandbox_id;
        std::string base_repo;
        std::string name;
        std::string frontend = "auto";
        bool include_dirty = true;
        bool include_diff = true;
        long long max_out_i = 16384;
        long long timeout_ms_i = 60000;
        json::get_string(args_json, "command", &command);
        json::get_string_array(args_json, "argv", &argv);
        json::get_string(args_json, "sandbox_id", &sandbox_id);
        json::get_string(args_json, "base_repo", &base_repo);
        json::get_string(args_json, "name", &name);
        json::get_string(args_json, "frontend", &frontend);
        json::get_bool(args_json, "include_dirty", &include_dirty);
        json::get_bool(args_json, "include_diff", &include_diff);
        json::get_int64(args_json, "max_output_bytes", &max_out_i);
        json::get_int64(args_json, "timeout_ms", &timeout_ms_i);
        if (max_out_i < 256) max_out_i = 256;
        if (max_out_i > 65536) max_out_i = 65536;
        if (timeout_ms_i < 1000) timeout_ms_i = 1000;
        if (timeout_ms_i > 600000) timeout_ms_i = 600000;
        const std::size_t max_out = static_cast<std::size_t>(max_out_i);

        if (command.empty() && argv.empty()) {
            return make_structured_error_result("ERR_INVALID_ARGUMENT", "sandbox_exec requires either 'command' or 'argv'", "auto_retry", "fix_arguments", "Provide either 'command' (shell string) or 'argv' (string array).");
        }
        if (!command.empty() && !argv.empty()) {
            return make_structured_error_result("ERR_INVALID_ARGUMENT", "pass either 'command' or 'argv', not both", "auto_retry", "fix_arguments", "Provide only one of 'command' or 'argv'.");
        }

        const bool ephemeral = sandbox_id.empty();
        bool auto_destroy = ephemeral;
        json::get_bool(args_json, "auto_destroy", &auto_destroy);

        fs::path cg_root;
        StoreEntry entry;
        std::string err;
        if (ephemeral) {
            if (!create_mcp_sandbox(base_repo, name.empty() ? "exec" : name, frontend,
                                    include_dirty, explicit_store_dir, &cg_root, &entry, &err)) {
                return make_classified_error_result(err);
            }
        } else {
            if (!resolve_mcp_entry(sandbox_id, base_repo, explicit_store_dir, &cg_root, &entry, &err)) {
                return make_classified_error_result(err);
            }
            if (!engine_status(entry).mounted) {
                MountOptions mopts;
                mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
                if (!engine_mount(entry, mopts, &err)) {
                    return make_classified_error_result(err);
                }
            }
        }

        std::vector<std::string> exec_argv = argv;
        if (exec_argv.empty()) {
#ifdef _WIN32
            exec_argv = {"cmd.exe", "/C", command};
#else
            exec_argv = {"/bin/sh", "-c", command};
#endif
        }

        struct ScopedWsEnv {
            struct Saved { std::string k; bool had; std::string v; };
            std::vector<Saved> saved;
            bool injected = false;
            explicit ScopedWsEnv(const fs::path &root) {
                WorkspaceConfig wc;
                if (!load_workspace_config(root, &wc) || !wc.is_workspace) return;
                const auto pairs = build_workspace_cache_env(root, true);
                for (const auto &kv : pairs) {
#ifdef _WIN32
                    int kn = MultiByteToWideChar(CP_UTF8, 0, kv.first.data(), static_cast<int>(kv.first.size()), nullptr, 0);
                    std::wstring wk(static_cast<std::size_t>(kn), L'\0');
                    MultiByteToWideChar(CP_UTF8, 0, kv.first.data(), static_cast<int>(kv.first.size()), wk.data(), kn);
                    DWORD cur_len = GetEnvironmentVariableW(wk.c_str(), nullptr, 0);
                    bool had = (cur_len > 0);
                    std::string old_u8;
                    if (had) {
                        std::wstring wold(cur_len, L'\0');
                        DWORD got = GetEnvironmentVariableW(wk.c_str(), wold.data(), cur_len);
                        if (got > 0) {
                            int un = WideCharToMultiByte(CP_UTF8, 0, wold.data(), static_cast<int>(got), nullptr, 0, nullptr, nullptr);
                            old_u8.resize(static_cast<std::size_t>(un));
                            WideCharToMultiByte(CP_UTF8, 0, wold.data(), static_cast<int>(got), old_u8.data(), un, nullptr, nullptr);
                        }
                    }
                    saved.push_back(Saved{kv.first, had, old_u8});
                    int vn = MultiByteToWideChar(CP_UTF8, 0, kv.second.data(), static_cast<int>(kv.second.size()), nullptr, 0);
                    std::wstring wv(static_cast<std::size_t>(vn), L'\0');
                    MultiByteToWideChar(CP_UTF8, 0, kv.second.data(), static_cast<int>(kv.second.size()), wv.data(), vn);
                    SetEnvironmentVariableW(wk.c_str(), wv.c_str());
#else
                    const char *cur = std::getenv(kv.first.c_str());
                    saved.push_back(Saved{kv.first, cur != nullptr, cur ? std::string(cur) : std::string()});
                    ::setenv(kv.first.c_str(), kv.second.c_str(), 1);
#endif
                }
                injected = !pairs.empty();
            }
            ~ScopedWsEnv() {
                for (auto it = saved.rbegin(); it != saved.rend(); ++it) {
#ifdef _WIN32
                    int kn = MultiByteToWideChar(CP_UTF8, 0, it->k.data(), static_cast<int>(it->k.size()), nullptr, 0);
                    std::wstring wk(static_cast<std::size_t>(kn), L'\0');
                    MultiByteToWideChar(CP_UTF8, 0, it->k.data(), static_cast<int>(it->k.size()), wk.data(), kn);
                    if (it->had) {
                        int vn = MultiByteToWideChar(CP_UTF8, 0, it->v.data(), static_cast<int>(it->v.size()), nullptr, 0);
                        std::wstring wv(static_cast<std::size_t>(vn), L'\0');
                        MultiByteToWideChar(CP_UTF8, 0, it->v.data(), static_cast<int>(it->v.size()), wv.data(), vn);
                        SetEnvironmentVariableW(wk.c_str(), wv.c_str());
                    } else {
                        SetEnvironmentVariableW(wk.c_str(), nullptr);
                    }
#else
                    if (it->had) ::setenv(it->k.c_str(), it->v.c_str(), 1);
                    else ::unsetenv(it->k.c_str());
#endif
                }
            }
        } ws_env_guard(cg_root);
        const ProcessResult proc = run_process(exec_argv, fs::path(entry.mount_point_abs), static_cast<int>(timeout_ms_i));
        bool out_trunc = false, err_trunc = false;
        const std::string out_s = truncate_output_bounded(proc.stdout_str, max_out, &out_trunc);
        const std::string err_s = truncate_output_bounded(proc.stderr_str, max_out, &err_trunc);

        std::vector<CowChange> changes;
        if (include_diff) {
            scan_cow_changes(entry.base_repo, entry.cow_dir_abs, &changes, nullptr, entry.env_submounts);
        }

        bool destroyed = false;
        std::string destroy_warn;
        if (auto_destroy) {
            std::string uerr;
            if (engine_unmount(entry, false, &uerr)) {
                cleanup_external_mountpoint(entry);
                std::error_code ec;
                remove_all_force(entry.store_dir_abs, ec);
                remove_registry_entry(cg_root, entry.id);
                destroyed = true;
            } else {
                destroy_warn = "auto_destroy unmount failed: " + uerr;
            }
        }

        if (proc.timed_out) {
            std::ostringstream os;
            os << "{\"error\":true"
               << ",\"error_code\":\"ERR_TIMEOUT\""
               << ",\"message\":" << json::quote("sandbox_exec timed out after " + std::to_string(timeout_ms_i) + " ms")
               << ",\"recovery_policy\":\"auto_retry\""
               << ",\"suggested_action\":\"retry_with_higher_timeout_or_narrow_command\""
               << ",\"hint\":\"The process tree was terminated cleanly. Pass a higher timeout_ms (up to 600000) or narrow the command.\""
               << ",\"exit_code\":124"
               << ",\"timed_out\":true"
               << ",\"stdout\":" << json::quote(out_s)
               << ",\"stderr\":" << json::quote(err_s)
               << ",\"ephemeral\":" << (ephemeral ? "true" : "false")
               << ",\"destroyed\":" << (destroyed ? "true" : "false")
           << ",\"workspace_env_injected\":" << (ws_env_guard.injected ? "true" : "false");
            if (!destroyed) {
                os << ",\"sandbox_id\":" << json::quote(entry.id)
                   << ",\"mountpoint\":" << json::quote(entry.mount_point_abs);
            }
            if (!destroy_warn.empty()) {
                os << ",\"destroy_warning\":" << json::quote(destroy_warn);
            }
            os << "}";
            return make_tool_result(os.str(), true);
        }

        std::ostringstream os;
        os << "{\"ok\":true"
           << ",\"exit_code\":" << proc.exit_code
           << ",\"stdout\":" << json::quote(out_s)
           << ",\"stderr\":" << json::quote(err_s)
           << ",\"truncated\":" << ((out_trunc || err_trunc) ? "true" : "false")
           << ",\"ephemeral\":" << (ephemeral ? "true" : "false")
           << ",\"destroyed\":" << (destroyed ? "true" : "false")
           << ",\"workspace_env_injected\":" << (ws_env_guard.injected ? "true" : "false");
        if (!destroyed) {
            os << ",\"sandbox_id\":" << json::quote(entry.id)
               << ",\"mountpoint\":" << json::quote(entry.mount_point_abs);
        }
        if (include_diff) {
            os << ",\"changes_count\":" << changes.size() << ",\"changes\":[";
            const std::size_t cap = std::min<std::size_t>(changes.size(), 64);
            for (std::size_t i = 0; i < cap; ++i) {
                if (i > 0) os << ",";
                os << "{\"kind\":" << json::quote(change_kind_name(changes[i].kind))
                   << ",\"path\":" << json::quote(changes[i].rel_path) << "}";
            }
            os << "]";
        }
        if (!destroy_warn.empty()) {
            os << ",\"warning\":" << json::quote(destroy_warn);
        }
        os << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "sandbox_create") {
        std::string base_repo;
        std::string name;
        std::string frontend = "auto";
        std::string upper_mode;
        bool include_dirty = true;
        json::get_string(args_json, "base_repo", &base_repo);
        json::get_string(args_json, "name", &name);
        json::get_string(args_json, "frontend", &frontend);
        json::get_string(args_json, "upper_mode", &upper_mode);
        json::get_bool(args_json, "include_dirty", &include_dirty);

        fs::path cg_root;
        StoreEntry e;
        std::string err;
        if (!create_mcp_sandbox(base_repo, name, frontend, include_dirty,
                                explicit_store_dir, &cg_root, &e, &err, upper_mode)) {
            return make_classified_error_result(err);
        }
        const MountStatus st = engine_status(e);
        const std::string warn = engine_last_mount_warning();
        std::ostringstream os;
        os << "{\"ok\":true,\"id\":" << json::quote(e.id)
           << ",\"path\":" << json::quote(e.mount_point_abs)
           << ",\"mountpoint\":" << json::quote(e.mount_point_abs)
           << ",\"base_repo\":" << json::quote(e.base_repo)
           << ",\"frontend\":" << json::quote(e.frontend)
           << ",\"upper_backend\":" << json::quote(e.upper_backend.empty() ? "ntfs" : e.upper_backend)
           << ",\"pid\":" << st.pid;
        if (!warn.empty()) os << ",\"warning\":" << json::quote(warn);
        os << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "sandbox_list") {
        std::string base_repo;
        json::get_string(args_json, "base_repo", &base_repo);
        const fs::path cg_root = resolve_store_root_for_list(base_repo, explicit_store_dir);
        std::vector<StoreEntry> all;
        load_registry(cg_root, &all);
        std::ostringstream os;
        os << "{\"ok\":true,\"cowgit_root\":" << json::quote(to_generic_string(cg_root))
           << ",\"sandboxes\":[";
        bool first = true;
        for (const auto &e : all) {
            if (e.kind != EntryKind::Sandbox) continue;
            const MountStatus st = engine_status(e);
            if (!first) os << ",";
            first = false;
            os << "{\"id\":" << json::quote(e.id)
               << ",\"name\":" << json::quote(e.name)
               << ",\"path\":" << json::quote(e.mount_point_abs)
               << ",\"mountpoint\":" << json::quote(e.mount_point_abs)
               << ",\"base_repo\":" << json::quote(e.base_repo)
               << ",\"branch\":" << json::quote(e.branch)
               << ",\"frontend\":" << json::quote(e.frontend)
               << ",\"mounted\":" << (st.mounted ? "true" : "false")
               << ",\"active\":" << (st.mounted ? "true" : "false")
               << ",\"desired_state\":" << json::quote(e.desired_state.empty() ? "mounted" : e.desired_state)
               << ",\"pending_remount\":" << ((!st.mounted && e.desired_state != "unmounted") ? "true" : "false")
               << ",\"pid\":" << st.pid << "}";
        }
        os << "]}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "worktree_add") {
        std::string base_repo;
        std::string branch;
        std::string start_ref = "HEAD";
        std::string explicit_path;
        std::string frontend = "auto";
        std::string upper_mode;
        std::vector<std::string> req_share;
        json::get_string(args_json, "base_repo", &base_repo);
        json::get_string(args_json, "branch", &branch);
        json::get_string(args_json, "start_ref", &start_ref);
        json::get_string(args_json, "path", &explicit_path);
        json::get_string(args_json, "frontend", &frontend);
        json::get_string(args_json, "upper_mode", &upper_mode);
        json::get_string_array(args_json, "share_ignored", &req_share);
        bool create_branch = !branch.empty();
        json::get_bool(args_json, "create_branch", &create_branch);
        if (start_ref.empty()) start_ref = "HEAD";
        if (frontend.empty()) frontend = "auto";

        const fs::path base_p = base_repo.empty() ? fs::current_path() : fs::path(base_repo);
        BaseRepoInfo base;
        std::string err;
        if (!detect_base_repo(base_p, explicit_store_dir, &base, &err)) {
            return make_classified_error_result(err);
        }
        if (!ensure_cowgit_root(base.cowgit_root, false, &err)) {
            return make_classified_error_result(err);
        }

        const std::string repo_slug = sanitize_slug(base.repo_root.filename().string(), "repo");
        const std::string wt_label = !branch.empty()
                                         ? sanitize_slug(branch, "wt")
                                         : (!explicit_path.empty()
                                                ? sanitize_slug(fs::path(explicit_path).filename().string(), "wt")
                                                : "wt");
        const std::string short_id = generate_short_id(base.repo_root.string() + wt_label);
        const std::string entry_id = repo_slug + "__" + wt_label + "-" + short_id;

        const fs::path wt_store = base.cowgit_root / "worktrees" / entry_id;
        const RepoCowgitConfig rcfg = load_repo_config(base.repo_root);
        fs::path mount_point;
        if (!resolve_entry_mount_point(base.repo_root, wt_store / "view", rcfg, entry_id,
                                       explicit_path, &mount_point, &err)) {
            return make_classified_error_result(err);
        }
        {
            std::vector<StoreEntry> existing_reg;
            load_registry(base.cowgit_root, &existing_reg);
            const std::string want_mp = to_generic_string(normalize_abs_path(mount_point));
            for (const auto &reg_e : existing_reg) {
                if (reg_e.mount_point_abs.empty()) continue;
                const std::string reg_mp = to_generic_string(normalize_abs_path(reg_e.mount_point_abs));
#ifdef _WIN32
                bool same_mp = (reg_mp.size() == want_mp.size());
                for (std::size_t ci = 0; same_mp && ci < reg_mp.size(); ++ci) {
                    if (std::tolower(static_cast<unsigned char>(reg_mp[ci])) !=
                        std::tolower(static_cast<unsigned char>(want_mp[ci]))) same_mp = false;
                }
#else
                const bool same_mp = (reg_mp == want_mp);
#endif
                if (same_mp) {
                    if (engine_status(reg_e).mounted) {
                        return make_structured_error_result(
                            "ERR_MOUNTPOINT_IN_USE",
                            "mountpoint is already in use by active entry '" + reg_e.id +
                                "' (" + reg_e.mount_point_abs + "); remove or unmount it first",
                            "user_action",
                            "choose_other_path_or_remove",
                            "Use a different path or remove the existing worktree first.");
                    }
                    return make_structured_error_result(
                        "ERR_UNMOUNTED_ENTRY_CONFLICT",
                        "existing unmounted " + std::string(entry_kind_name(reg_e.kind)) +
                            " '" + reg_e.id + "' is already bound to '" + reg_e.mount_point_abs +
                            "'. Call MCP tool 'worktree_mount' (or 'cowgit worktree mount " + reg_e.mount_point_abs +
                            "') to restore it without losing untracked files, or call 'worktree_remove' to discard it first.",
                        "auto_retry",
                        "call_worktree_mount",
                        "Call worktree_mount with worktree_id='" + reg_e.id +
                            "' (or path='" + reg_e.mount_point_abs +
                            "') to restore the existing worktree, or worktree_remove to discard it.");
                }
            }
        }
        const fs::path cow_dir = wt_store / "cow";
        const fs::path snaps_dir = wt_store / "snapshots";
        const fs::path meta_dir = wt_store / "meta";

        std::error_code ec;
        fs::create_directories(cow_dir, ec);
        fs::create_directories(snaps_dir, ec);
        fs::create_directories(meta_dir, ec);

        std::vector<std::string> raw_ignored = req_share;
        raw_ignored.insert(raw_ignored.end(), rcfg.share_ignored.begin(), rcfg.share_ignored.end());
        WorkspaceConfig wcfg;
        if (load_workspace_config(base.cowgit_root, &wcfg)) {
            raw_ignored.insert(raw_ignored.end(),
                               wcfg.default_share_ignored.begin(),
                               wcfg.default_share_ignored.end());
        }
        const std::vector<std::string> share_ignored =
            normalize_share_ignored(raw_ignored, base.repo_root);

        const std::string resolved_frontend =
            (frontend.empty() || frontend == "auto") ? default_platform_frontend() : frontend;
#ifdef _WIN32
        const bool disable_symlinks = (resolved_frontend == "winfsp");
#else
        const bool disable_symlinks = false;
#endif
        fs::path wt_git_dir;
        if (!create_worktree_metadata(base, entry_id, branch, create_branch,
                                      start_ref, mount_point, &wt_git_dir, &err,
                                      disable_symlinks)) {
            fs::remove_all(wt_store, ec);
            return make_classified_error_result(err);
        }

        StoreEntry e;
        e.kind = EntryKind::Worktree;
        e.id = entry_id;
        e.name = wt_label;
        e.base_repo = to_generic_string(base.repo_root);
        e.store_dir_abs = to_generic_string(wt_store);
        e.store_dir_rel = to_generic_string(fs::relative(wt_store, base.cowgit_root, ec));
        e.mount_point_abs = to_generic_string(mount_point);
        e.mount_point_rel = to_generic_string(fs::relative(mount_point, base.cowgit_root, ec));
        e.git_dir_abs = to_generic_string(wt_git_dir);
        e.cow_dir_abs = to_generic_string(cow_dir);
        e.snapshots_dir_abs = to_generic_string(snaps_dir);
        e.meta_dir_abs = to_generic_string(meta_dir);
        e.branch = branch;
        e.base_commit = base.head_commit;
        e.frontend = resolved_frontend;
        const std::string eff_wt_upper = !rcfg.upper_mode.empty() ? rcfg.upper_mode : wcfg.default_upper;
        e.upper_backend = resolve_upper_backend(upper_mode, eff_wt_upper, resolved_frontend);
        e.include_dirty = false;
        e.share_ignored = share_ignored;
        e.env_submounts = rcfg.env_submounts;
        const ProfileDetectionResult wt_prof = detect_ecosystem_profiles(base.repo_root, false);
        if (!wt_prof.scratch_paths.empty()) {
            e.scratch_submounts = materialize_scratch_submounts(wt_prof.scratch_paths, wt_store);
        }
        if (wcfg.auto_env) {
            const auto matches = resolve_auto_env_matches(base.repo_root, to_generic_string(base.common_git_dir), start_ref, false);
            for (const auto &m : matches) {
                if (!m.matched || m.source_path.empty() || m.mount_target.empty()) continue;
                const std::string prefix = m.mount_target + "=";
                bool exists_already = false;
                for (const auto &s : e.env_submounts) {
                    if (s.rfind(prefix, 0) == 0) { exists_already = true; break; }
                }
                if (!exists_already) e.env_submounts.push_back(prefix + m.source_path);
            }
        }
        append_submounts_to_git_exclude(wt_git_dir, e.env_submounts);

        if (!write_entry_state(e, &err)) {
            remove_worktree_metadata(base.repo_root, wt_git_dir);
            if (create_branch && !branch.empty()) delete_local_branch_ref(base.common_git_dir, branch);
            fs::remove_all(wt_store, ec);
            return make_classified_error_result(err);
        }

        MountOptions mopts;
        mopts.frontend = frontend;
        mopts.upper_backend = e.upper_backend;
        mopts.fresh_worktree = true;
#ifdef _WIN32
        json::get_bool(args_json, "fsmonitor", &mopts.fsmonitor);
#endif
        if (!engine_mount(e, mopts, &err)) {
            remove_worktree_metadata(base.repo_root, wt_git_dir);
            if (create_branch && !branch.empty()) delete_local_branch_ref(base.common_git_dir, branch);
            cleanup_external_mountpoint(e);
            fs::remove_all(wt_store, ec);
            return make_classified_error_result(err);
        }

        upsert_registry_entry(base.cowgit_root, e);
        const MountStatus st = engine_status(e);
        const auto warn = engine_last_mount_warning();
        const std::string default_ub =
#ifdef _WIN32
            "ntfs";
#elif defined(__APPLE__)
            "apfs";
#else
            "posix";
#endif
        const std::string res = "{\"ok\":true,\"id\":" + json::quote(e.id) +
                                ",\"path\":" + json::quote(e.mount_point_abs) +
                                ",\"mountpoint\":" + json::quote(e.mount_point_abs) +
                                ",\"base_repo\":" + json::quote(e.base_repo) +
                                ",\"branch\":" + json::quote(e.branch) +
                                ",\"frontend\":" + json::quote(e.frontend) +
                                ",\"upper_backend\":" + json::quote(e.upper_backend.empty() ? default_ub : e.upper_backend) +
                                ",\"pid\":" + std::to_string(st.pid) +
                                ",\"share_ignored\":" + json::string_array(e.share_ignored) +
                                (warn.empty() ? "" : ",\"warning\":" + json::quote(warn)) + "}";
        return make_tool_result(res, false);
    }

    if (tool_name == "worktree_list") {
        std::string base_repo;
        json::get_string(args_json, "base_repo", &base_repo);
        const fs::path cg_root = resolve_store_root_for_list(base_repo, explicit_store_dir);
        std::vector<StoreEntry> all;
        load_registry(cg_root, &all);
        std::ostringstream os;
        os << "{\"ok\":true,\"cowgit_root\":" << json::quote(to_generic_string(cg_root))
           << ",\"worktrees\":[";
        bool first = true;
        for (const auto &e : all) {
            if (e.kind != EntryKind::Worktree) continue;
            const MountStatus st = engine_status(e);
            if (!first) os << ",";
            first = false;
            os << "{\"id\":" << json::quote(e.id)
               << ",\"name\":" << json::quote(e.name)
               << ",\"path\":" << json::quote(e.mount_point_abs)
               << ",\"mountpoint\":" << json::quote(e.mount_point_abs)
               << ",\"base_repo\":" << json::quote(e.base_repo)
               << ",\"branch\":" << json::quote(e.branch)
               << ",\"frontend\":" << json::quote(e.frontend)
               << ",\"mounted\":" << (st.mounted ? "true" : "false")
               << ",\"active\":" << (st.mounted ? "true" : "false")
               << ",\"desired_state\":" << json::quote(e.desired_state.empty() ? "mounted" : e.desired_state)
               << ",\"pending_remount\":" << ((!st.mounted && e.desired_state != "unmounted") ? "true" : "false")
               << ",\"pid\":" << st.pid
               << ",\"share_ignored\":" << json::string_array(e.share_ignored) << "}";
        }
        os << "]}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "worktree_remove") {
        std::string worktree_id;
        std::string base_repo;
        json::get_string(args_json, "worktree_id", &worktree_id);
        json::get_string(args_json, "base_repo", &base_repo);
        if (worktree_id.empty()) {
            return make_structured_error_result("ERR_INVALID_ARGUMENT", "missing required argument: worktree_id", "auto_retry", "fix_arguments", "Call worktree_list with base_repo to retrieve worktree_id.");
        }
        fs::path cg_root;
        StoreEntry entry;
        std::string err;
        if (!resolve_mcp_entry(worktree_id, base_repo, explicit_store_dir, &cg_root, &entry, &err)) {
            return make_classified_error_result(err);
        }
        if (entry.kind != EntryKind::Worktree) {
            return make_structured_error_result("ERR_INVALID_ARGUMENT", "entry is not a worktree: " + entry.id, "auto_retry", "fix_arguments", "Use sandbox_destroy for sandboxes or worktree_list to find a worktree_id.");
        }
        if (!engine_unmount(entry, false, &err)) {
            return make_unmount_error_result(err, fs::path(entry.mount_point_abs));
        }
        remove_worktree_metadata(entry.base_repo, entry.git_dir_abs);
        cleanup_external_mountpoint(entry);
        std::error_code ec;
        remove_all_force(entry.store_dir_abs, ec);
        remove_registry_entry(cg_root, entry.id);
        return make_tool_result("{\"ok\":true,\"removed\":" + json::quote(entry.id) + "}", false);
    }

    if (tool_name == "worktree_mount") {
        std::string worktree_id;
        std::string path_arg;
        std::string base_repo;
        std::string frontend;
        bool mount_all = false;
        bool adopt_stray = false;
        json::get_string(args_json, "worktree_id", &worktree_id);
        json::get_string(args_json, "path", &path_arg);
        json::get_string(args_json, "base_repo", &base_repo);
        json::get_string(args_json, "frontend", &frontend);
        json::get_bool(args_json, "all", &mount_all);
        json::get_bool(args_json, "adopt_stray", &adopt_stray);
        if (worktree_id.empty()) worktree_id = path_arg;

        auto mcp_mount_entry = [&](const StoreEntry &me, const MountOptions &mopts, std::size_t *adopted_out, std::string *merr) -> bool {
            if (adopted_out) *adopted_out = 0;
            fs::path stage_dir;
            std::size_t staged = 0;
            if (adopt_stray && !engine_status(me).mounted) {
                if (!stage_stray_mountpoint_files(me, &stage_dir, &staged, merr)) return false;
            }
            if (!engine_mount(me, mopts, merr)) {
                if (!stage_dir.empty()) rollback_staged_stray_files(stage_dir, path_from_utf8(me.mount_point_abs));
                return false;
            }
            if (!stage_dir.empty()) {
                std::string aerr;
                if (!apply_staged_stray_files(stage_dir, path_from_utf8(me.mount_point_abs), &aerr)) {
                    if (merr) *merr = "mounted worktree, but adopting stray files failed: " + aerr;
                    return false;
                }
                if (adopted_out) *adopted_out = staged;
            }
            return true;
        };

        if (mount_all) {
            const fs::path cg_root = resolve_store_root_for_list(base_repo, explicit_store_dir);
            std::vector<StoreEntry> all;
            load_registry(cg_root, &all);
            std::size_t mounted = 0, already_mounted = 0, failed = 0;
            std::ostringstream items;
            bool first = true;
            for (auto &e : all) {
                if (e.kind != EntryKind::Worktree) continue;
                const MountStatus st = engine_status(e);
                if (st.mounted) {
                    ++already_mounted;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"already_mounted\",\"pid\":" << st.pid << "}";
                    continue;
                }
                std::error_code pre_ec;
                if (!e.git_dir_abs.empty() && !fs::exists(e.git_dir_abs, pre_ec)) {
                    ++failed;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"failed\",\"error\":"
                          << json::quote("git metadata missing at " + e.git_dir_abs) << "}";
                    continue;
                }
                MountOptions mopts;
                mopts.frontend = frontend.empty() ? (e.frontend.empty() ? "auto" : e.frontend) : frontend;
                mopts.upper_backend = e.upper_backend;
                std::string err;
                std::size_t adopted = 0;
                if (mcp_mount_entry(e, mopts, &adopted, &err)) {
                    e.desired_state = "mounted";
                    write_entry_state(e, nullptr);
                    upsert_registry_entry(cg_root, e);
                    const MountStatus nst = engine_status(e);
                    ++mounted;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"mounted\",\"adopted_stray\":" << adopted
                          << ",\"pid\":" << nst.pid << "}";
                } else {
                    ++failed;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"failed\",\"error\":" << json::quote(err) << "}";
                }
            }
            std::ostringstream os;
            os << "{\"ok\":" << (failed == 0 ? "true" : "false")
               << ",\"all\":true,\"mounted\":" << mounted
               << ",\"already_mounted\":" << already_mounted
               << ",\"failed\":" << failed
               << ",\"results\":[" << items.str() << "]}";
            return make_tool_result(os.str(), failed != 0);
        }

        if (worktree_id.empty()) {
            return make_structured_error_result(
                "ERR_INVALID_ARGUMENT",
                "missing required argument: provide worktree_id, path, or all=true",
                "auto_retry", "fix_arguments",
                "Call worktree_list with base_repo to retrieve worktree_id, or pass all=true.");
        }
        fs::path cg_root;
        StoreEntry entry;
        std::string err;
        if (!resolve_mcp_entry(worktree_id, base_repo, explicit_store_dir, &cg_root, &entry, &err)) {
            return make_classified_error_result(err);
        }
        if (entry.kind != EntryKind::Worktree) {
            return make_structured_error_result(
                "ERR_INVALID_ARGUMENT", "entry is not a worktree: " + entry.id,
                "auto_retry", "fix_arguments",
                "Use recover for sandboxes or worktree_list to find a worktree_id.");
        }
        const MountStatus st = engine_status(entry);
        if (st.mounted) {
            const std::string res = "{\"ok\":true,\"status\":\"already_mounted\",\"id\":" + json::quote(entry.id) +
                                    ",\"path\":" + json::quote(entry.mount_point_abs) +
                                    ",\"frontend\":" + json::quote(st.frontend.empty() ? entry.frontend : st.frontend) +
                                    ",\"pid\":" + std::to_string(st.pid) + "}";
            return make_tool_result(res, false);
        }
        std::error_code pre_ec;
        if (!entry.git_dir_abs.empty() && !fs::exists(entry.git_dir_abs, pre_ec)) {
            return make_structured_error_result(
                "ERR_GIT_METADATA_MISSING",
                "git metadata missing at " + entry.git_dir_abs +
                    " (base repo may have been moved or deleted; call worktree_remove to clean up)",
                "user_action", "call_worktree_remove",
                "Call worktree_remove with worktree_id='" + entry.id + "' to clean up the orphaned entry.");
        }
        MountOptions mopts;
        mopts.frontend = frontend.empty() ? (entry.frontend.empty() ? "auto" : entry.frontend) : frontend;
        mopts.upper_backend = entry.upper_backend;
        std::size_t adopted = 0;
        if (!mcp_mount_entry(entry, mopts, &adopted, &err)) {
            return make_classified_error_result(err);
        }
        entry.desired_state = "mounted";
        write_entry_state(entry, nullptr);
        upsert_registry_entry(cg_root, entry);
        const MountStatus nst = engine_status(entry);
        const std::string res = "{\"ok\":true,\"status\":\"mounted\",\"id\":" + json::quote(entry.id) +
                                ",\"path\":" + json::quote(entry.mount_point_abs) +
                                ",\"adopted_stray\":" + std::to_string(adopted) +
                                ",\"frontend\":" + json::quote(nst.frontend.empty() ? entry.frontend : nst.frontend) +
                                ",\"pid\":" + std::to_string(nst.pid) + "}";
        return make_tool_result(res, false);
    }

    if (tool_name == "recover") {
        std::string base_repo;
        std::string frontend;
        bool recover_all = false;
        bool dry_run = false;
        json::get_string(args_json, "base_repo", &base_repo);
        json::get_string(args_json, "frontend", &frontend);
        json::get_bool(args_json, "all", &recover_all);
        json::get_bool(args_json, "dry_run", &dry_run);

        std::vector<fs::path> target_roots;
        if (recover_all) {
            target_roots = load_global_cowgit_roots();
            const fs::path local_root = resolve_store_root_for_list(base_repo, explicit_store_dir);
            std::error_code ec;
            if (!local_root.empty() && fs::exists(local_root, ec)) {
                const std::string ls = to_generic_string(normalize_abs_path(local_root));
                bool dup = false;
                for (const auto &r : target_roots) {
                    if (to_generic_string(normalize_abs_path(r)) == ls) { dup = true; break; }
                }
                if (!dup) target_roots.push_back(local_root);
            }
        } else {
            target_roots.push_back(resolve_store_root_for_list(base_repo, explicit_store_dir));
        }

        std::size_t already_mounted = 0, recovered = 0, skipped_unmounted = 0, failed = 0;
        std::ostringstream items;
        bool first = true;
        for (const auto &cur_root : target_roots) {
            std::vector<StoreEntry> entries;
            load_registry(cur_root, &entries);
            for (auto &e : entries) {
                const MountStatus st = engine_status(e);
                if (st.mounted) {
                    ++already_mounted;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"already_mounted\"}";
                    continue;
                }
                if (e.desired_state == "unmounted") {
                    ++skipped_unmounted;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"skipped_unmounted\"}";
                    continue;
                }
                std::error_code pre_ec;
                const bool missing_git_meta =
                    !(e.kind == EntryKind::Sandbox && e.include_dirty) &&
                    !e.git_dir_abs.empty() && !fs::exists(e.git_dir_abs, pre_ec);
                if (missing_git_meta) {
                    ++failed;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"failed\",\"error\":"
                          << json::quote("git metadata missing at " + e.git_dir_abs) << "}";
                    continue;
                }
                if (dry_run) {
                    ++recovered;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"would_recover\"}";
                    continue;
                }
                MountOptions mopts;
                mopts.frontend = frontend.empty() ? (e.frontend.empty() ? "auto" : e.frontend) : frontend;
                mopts.upper_backend = e.upper_backend;
                std::string err;
                if (engine_mount(e, mopts, &err)) {
                    ++recovered;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"recovered\"}";
                } else {
                    ++failed;
                    if (!first) items << ",";
                    first = false;
                    items << "{\"id\":" << json::quote(e.id)
                          << ",\"path\":" << json::quote(e.mount_point_abs)
                          << ",\"status\":\"failed\",\"error\":" << json::quote(err) << "}";
                }
            }
        }
        std::ostringstream os;
        os << "{\"ok\":" << (failed == 0 ? "true" : "false")
           << ",\"all\":" << (recover_all ? "true" : "false")
           << ",\"dry_run\":" << (dry_run ? "true" : "false")
           << ",\"roots_scanned\":" << target_roots.size()
           << ",\"already_mounted\":" << already_mounted
           << ",\"recovered\":" << recovered
           << ",\"skipped_unmounted\":" << skipped_unmounted
           << ",\"failed\":" << failed
           << ",\"results\":[" << items.str() << "]}";
        return make_tool_result(os.str(), failed != 0);
    }

    std::string sandbox_id;
    std::string base_repo;
    json::get_string(args_json, "sandbox_id", &sandbox_id);
    json::get_string(args_json, "base_repo", &base_repo);
    if (sandbox_id.empty()) {
        return make_structured_error_result("ERR_INVALID_ARGUMENT", "missing required argument: sandbox_id", "auto_retry", "fix_arguments", "Call sandbox_list with base_repo to retrieve sandbox_id.");
    }

    fs::path cg_root;
    StoreEntry entry;
    std::string err;
    if (!resolve_mcp_entry(sandbox_id, base_repo, explicit_store_dir, &cg_root, &entry, &err)) {
        return make_classified_error_result(err);
    }

    if (tool_name == "sandbox_snapshot") {
        std::string label;
        json::get_string(args_json, "label", &label);
        const bool need_quiesce = is_block_overlay_cow(entry.cow_dir_abs) && engine_status(entry).mounted;
        if (need_quiesce && !engine_unmount(entry, false, &err)) {
            return make_unmount_error_result(err, fs::path(entry.mount_point_abs));
        }
        SnapshotInfo snap;
        const bool snap_ok = create_cow_snapshot(entry.cow_dir_abs, entry.snapshots_dir_abs, entry.git_dir_abs, label, &snap, &err);
        if (need_quiesce) {
            MountOptions mopts;
            mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            std::string rem_err;
            if (!engine_mount(entry, mopts, &rem_err) && snap_ok) {
                return make_classified_error_result("snapshot created but remount failed: " + rem_err);
            }
        }
        if (!snap_ok) {
            return make_classified_error_result(err);
        }
        const std::string res = "{\"ok\":true,\"snapshot_id\":" + json::quote(snap.id) +
                                ",\"label\":" + json::quote(snap.label) +
                                ",\"created_at\":" + json::quote(snap.created_at) + "}";
        return make_tool_result(res, false);
    }

    if (tool_name == "sandbox_reset") {
        std::string snap_id;
        json::get_string(args_json, "snapshot_id", &snap_id);
        const bool was_mounted = engine_status(entry).mounted;
#ifndef __APPLE__
        if (was_mounted && !engine_unmount(entry, false, &err)) {
            return make_unmount_error_result(err, fs::path(entry.mount_point_abs));
        }
#endif
        if (!reset_cow_to_snapshot(entry.cow_dir_abs, entry.snapshots_dir_abs, entry.git_dir_abs, snap_id, &err)) {
            return make_classified_error_result(err);
        }
#ifndef __APPLE__
        if (was_mounted) {
            MountOptions mopts;
            mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
            if (!engine_mount(entry, mopts, &err)) {
                return make_classified_error_result(err);
            }
        }
#else
        (void)was_mounted;
#endif
        return make_tool_result("{\"ok\":true,\"id\":" + json::quote(entry.id) +
                                ",\"snapshot_id\":" + json::quote(snap_id) + "}", false);
    }

    if (tool_name == "sandbox_reset_env") {
        std::string mount_prefix;
        json::get_string(args_json, "mount", &mount_prefix);
        std::vector<std::string> targets;
        bool had_changes = false;
        if (!inspect_env_submount_upper(entry.cow_dir_abs, entry.env_submounts, mount_prefix,
                                        &targets, &had_changes, &err)) {
            return make_classified_error_result(err);
        }
        double usable_ms = 0.0;
        double stage_ms = 0.0;
        double reclaim_ms = 0.0;
        std::string reclaim_warn;
        if (had_changes) {
            const auto t_start = std::chrono::steady_clock::now();
            const bool was_mounted = engine_status(entry).mounted;
            if (was_mounted && !engine_unmount(entry, false, &err)) {
                return make_unmount_error_result(err, fs::path(entry.mount_point_abs));
            }
            SubmountResetResult res;
            if (!detach_env_submount_upper(entry.cow_dir_abs, entry.env_submounts, mount_prefix, &res, &err)) {
                if (was_mounted) {
                    MountOptions mopts;
                    mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
                    engine_mount(entry, mopts, nullptr);
                }
                return make_classified_error_result(err);
            }
            stage_ms = res.stage_ms;
            if (was_mounted) {
                MountOptions mopts;
                mopts.frontend = entry.frontend.empty() ? "auto" : entry.frontend;
                if (!engine_mount(entry, mopts, &err)) {
                    return make_classified_error_result(err);
                }
            }
            usable_ms = std::chrono::duration<double, std::milli>(
                            std::chrono::steady_clock::now() - t_start)
                            .count();
            std::string rerr;
            if (!reclaim_detached_submount(res.reclaim_dir, &reclaim_ms, &rerr)) {
                reclaim_warn = rerr;
            }
        }
        std::ostringstream os;
        os << "{\"ok\":true,\"id\":" << json::quote(entry.id)
           << ",\"reset_mounts\":" << json::string_array(targets)
           << ",\"had_changes\":" << (had_changes ? "true" : "false")
           << ",\"stage_ms\":" << stage_ms
           << ",\"usable_ms\":" << usable_ms
           << ",\"reclaim_ms\":" << reclaim_ms;
        if (!reclaim_warn.empty()) os << ",\"warning\":" << json::quote(reclaim_warn);
        os << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "sandbox_diff") {
        bool stat_only = false;
        bool include_patch = false;
        json::get_bool(args_json, "stat_only", &stat_only);
        json::get_bool(args_json, "include_patch", &include_patch);
        std::vector<CowChange> changes;
        std::string diff_text;
        if (include_patch && !stat_only) {
            if (!format_cow_diff(entry.base_repo, entry.cow_dir_abs, false, &changes, &diff_text, &err, entry.env_submounts)) {
                return make_classified_error_result(err);
            }
        } else {
            if (!scan_cow_changes(entry.base_repo, entry.cow_dir_abs, &changes, &err, entry.env_submounts)) {
                return make_classified_error_result(err);
            }
        }
        std::size_t added = 0, modified = 0, deleted = 0;
        for (const auto &c : changes) {
            if (c.kind == ChangeKind::Added) ++added;
            else if (c.kind == ChangeKind::Modified) ++modified;
            else ++deleted;
        }
        std::ostringstream os;
        os << "{\"ok\":true,\"id\":" << json::quote(entry.id)
           << ",\"added\":" << added << ",\"modified\":" << modified << ",\"deleted\":" << deleted;
        if (!stat_only) {
            os << ",\"changes\":[";
            for (std::size_t i = 0; i < changes.size(); ++i) {
                if (i > 0) os << ",";
                os << "{\"kind\":" << json::quote(change_kind_name(changes[i].kind))
                   << ",\"path\":" << json::quote(changes[i].rel_path)
                   << ",\"bytes\":" << changes[i].size << "}";
            }
            os << "]";
            if (include_patch) {
                bool p_trunc = false;
                const std::string bounded = truncate_output_bounded(diff_text, 32768, &p_trunc);
                os << ",\"patch\":" << json::quote(bounded)
                   << ",\"patch_truncated\":" << (p_trunc ? "true" : "false");
            }
        }
        os << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "sandbox_apply") {
        bool dry_run = false;
        bool force = false;
        bool destroy_after = false;
        json::get_bool(args_json, "dry_run", &dry_run);
        json::get_bool(args_json, "force", &force);
        json::get_bool(args_json, "destroy_after", &destroy_after);

        std::vector<std::string> conflicts;
        const fs::path state_marker = fs::path(entry.meta_dir_abs) / "state.json";
        if (!detect_apply_conflicts(entry.base_repo, entry.cow_dir_abs, entry.base_repo,
                                    state_marker, &conflicts, &err, entry.env_submounts)) {
            return make_classified_error_result(err);
        }
        if (!conflicts.empty() && !force && !dry_run) {
            return make_structured_error_result(
                "ERR_APPLY_CONFLICT",
                "Base repository files were modified after sandbox creation; refusing blind overwrite. "
                "Inspect conflicts and pass force=true, or commit inside the sandbox and use sandbox_promote.",
                "ask_user",
                "show_diff_and_ask_user",
                "Do NOT automatically retry with force=true. Show conflicting paths/diff to the user and ask whether to force-apply or promote to a branch.",
                "\"conflicts\":" + json::string_array(conflicts));
        }

        std::vector<CowChange> applied;
        if (!apply_cow_changes(entry.base_repo, entry.cow_dir_abs, entry.base_repo, dry_run, &applied, &err, entry.env_submounts)) {
            return make_classified_error_result(err);
        }

        bool destroyed = false;
        std::string destroy_warn;
        if (destroy_after && !dry_run) {
            std::string uerr;
            if (engine_unmount(entry, false, &uerr)) {
                cleanup_external_mountpoint(entry);
                std::error_code ec;
                remove_all_force(entry.store_dir_abs, ec);
                remove_registry_entry(cg_root, entry.id);
                destroyed = true;
            } else {
                destroy_warn = "Applied changes, but destroy_after unmount failed: " + uerr;
            }
        }
        std::ostringstream os;
        os << "{\"ok\":true,\"dry_run\":" << (dry_run ? "true" : "false")
           << ",\"applied_count\":" << applied.size()
           << ",\"conflicts\":" << json::string_array(conflicts)
           << ",\"destroyed\":" << (destroyed ? "true" : "false");
        if (!destroy_warn.empty()) os << ",\"warning\":" << json::quote(destroy_warn);
        os << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "sandbox_promote") {
        std::string branch;
        bool destroy_after = false;
        json::get_string(args_json, "branch", &branch);
        json::get_bool(args_json, "destroy_after", &destroy_after);
        if (branch.empty()) {
            return make_structured_error_result("ERR_INVALID_ARGUMENT", "missing required argument: branch", "auto_retry", "fix_arguments", "Pass a target branch name to sandbox_promote.");
        }
        std::vector<CowChange> cow_changes;
        scan_cow_changes(entry.base_repo, entry.cow_dir_abs, &cow_changes, nullptr, entry.env_submounts);
        auto sb_head_res = run_process({"git", "--git-dir", entry.git_dir_abs, "rev-parse", "HEAD"});
        std::string sb_head = sb_head_res.exit_code == 0 ? sb_head_res.stdout_str : "";
        while (!sb_head.empty() && (sb_head.back() == '\n' || sb_head.back() == '\r' || sb_head.back() == ' ')) {
            sb_head.pop_back();
        }
        if (!promote_sandbox_to_branch(entry.base_repo, entry.git_dir_abs, branch, &err,
                                       entry.env_submounts, entry.base_commit)) {
            return make_classified_error_result(err);
        }
        bool destroyed = false;
        std::string destroy_warn;
        if (destroy_after) {
            std::string uerr;
            if (engine_unmount(entry, false, &uerr)) {
                cleanup_external_mountpoint(entry);
                std::error_code ec;
                remove_all_force(entry.store_dir_abs, ec);
                remove_registry_entry(cg_root, entry.id);
                destroyed = true;
            } else {
                destroy_warn = "Promoted branch, but destroy_after unmount failed: " + uerr;
            }
        }
        std::ostringstream os;
        os << "{\"ok\":true,\"branch\":" << json::quote(branch)
           << ",\"base_repo\":" << json::quote(entry.base_repo)
           << ",\"head_commit\":" << json::quote(sb_head)
           << ",\"uncommitted_changes\":" << cow_changes.size()
           << ",\"destroyed\":" << (destroyed ? "true" : "false");
        if (!cow_changes.empty() && !entry.base_commit.empty() && sb_head == entry.base_commit) {
            os << ",\"warning\":"
               << json::quote("Sandbox has " + std::to_string(cow_changes.size()) +
                              " uncommitted COW file change(s) and HEAD has not moved from base commit; "
                              "commit inside the sandbox mount before sandbox_promote, or use sandbox_apply.");
        } else if (!destroy_warn.empty()) {
            os << ",\"warning\":" << json::quote(destroy_warn);
        }
        os << "}";
        return make_tool_result(os.str(), false);
    }

    if (tool_name == "sandbox_destroy") {
        if (!engine_unmount(entry, false, &err)) {
            return make_unmount_error_result(err, fs::path(entry.mount_point_abs));
        }
        cleanup_external_mountpoint(entry);
        std::error_code ec;
        remove_all_force(entry.store_dir_abs, ec);
        remove_registry_entry(cg_root, entry.id);
        return make_tool_result("{\"ok\":true,\"destroyed\":" + json::quote(entry.id) + "}", false);
    }

    return make_structured_error_result("ERR_INVALID_ARGUMENT", "unknown tool: " + tool_name, "auto_retry", "fix_arguments", "Check tools/list for valid CowGit MCP tool names.");
}

struct JsonMember {
    std::string key;
    std::string raw_val;
};

bool skip_json_value(const std::string &s, std::size_t *pos) {
    if (!pos) return false;
    std::size_t i = json::skip_ws(s, *pos);
    if (i >= s.size()) return false;
    const char ch = s[i];
    if (ch == '"') {
        std::string tmp;
        if (!json::parse_quoted(s, &i, &tmp)) return false;
        *pos = i;
        return true;
    }
    if (ch == '{' || ch == '[') {
        const char open_c = ch;
        const char close_c = (ch == '{') ? '}' : ']';
        int depth = 0;
        bool in_str = false;
        for (; i < s.size(); ++i) {
            const char c = s[i];
            if (in_str) {
                if (c == '\\' && i + 1 < s.size()) { ++i; continue; }
                if (c == '"') in_str = false;
                continue;
            }
            if (c == '"') in_str = true;
            else if (c == open_c) ++depth;
            else if (c == close_c) {
                if (--depth == 0) {
                    *pos = i + 1;
                    return true;
                }
            }
        }
        return false;
    }
    const std::size_t start = i;
    while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
           !std::isspace(static_cast<unsigned char>(s[i]))) {
        ++i;
    }
    if (i == start) return false;
    *pos = i;
    return true;
}

bool parse_json_object_members(const std::string &obj,
                               std::vector<JsonMember> *out,
                               std::string *err_out) {
    if (!out) return false;
    out->clear();
    std::size_t i = json::skip_ws(obj, 0);
    if (i >= obj.size() || obj[i] != '{') {
        if (err_out) *err_out = "expected JSON object starting with '{'";
        return false;
    }
    ++i;
    i = json::skip_ws(obj, i);
    if (i < obj.size() && obj[i] == '}') {
        return true;
    }
    while (i < obj.size()) {
        std::string key;
        if (!json::parse_quoted(obj, &i, &key)) {
            if (err_out) *err_out = "malformed JSON object key";
            return false;
        }
        i = json::skip_ws(obj, i);
        if (i >= obj.size() || obj[i] != ':') {
            if (err_out) *err_out = "expected ':' after JSON key '" + key + "'";
            return false;
        }
        ++i;
        const std::size_t val_start = json::skip_ws(obj, i);
        std::size_t val_end = val_start;
        if (!skip_json_value(obj, &val_end)) {
            if (err_out) *err_out = "malformed JSON value for key '" + key + "'";
            return false;
        }
        out->push_back(JsonMember{std::move(key), obj.substr(val_start, val_end - val_start)});
        i = json::skip_ws(obj, val_end);
        if (i < obj.size() && obj[i] == ',') {
            ++i;
            i = json::skip_ws(obj, i);
            continue;
        }
        if (i < obj.size() && obj[i] == '}') {
            return true;
        }
        if (err_out) *err_out = "expected ',' or '}' in JSON object";
        return false;
    }
    if (err_out) *err_out = "unterminated JSON object";
    return false;
}

std::string format_mcp_servers_block(const std::vector<JsonMember> &servers) {
    if (servers.empty()) return "{}";
    std::ostringstream os;
    os << "{\n";
    for (std::size_t i = 0; i < servers.size(); ++i) {
        os << "    " << json::quote(servers[i].key) << ": " << servers[i].raw_val;
        if (i + 1 < servers.size()) os << ",";
        os << "\n";
    }
    os << "  }";
    return os.str();
}

bool patch_mcp_json_config(const std::string &existing,
                           const std::string &server_key,
                           const std::string &server_val_json,
                           bool remove_only,
                           std::string *out,
                           std::string *err_out) {
    std::string trimmed = existing;
    while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.back()))) trimmed.pop_back();
    std::size_t lead = 0;
    while (lead < trimmed.size() && std::isspace(static_cast<unsigned char>(trimmed[lead]))) ++lead;
    trimmed = trimmed.substr(lead);
    if (trimmed.empty()) trimmed = "{}";

    std::vector<JsonMember> root;
    if (!parse_json_object_members(trimmed, &root, err_out)) {
        return false;
    }

    int mcp_idx = -1;
    for (std::size_t i = 0; i < root.size(); ++i) {
        if (root[i].key == "mcpServers") {
            mcp_idx = static_cast<int>(i);
            break;
        }
    }

    std::vector<JsonMember> servers;
    if (mcp_idx >= 0) {
        if (!parse_json_object_members(root[static_cast<std::size_t>(mcp_idx)].raw_val, &servers, err_out)) {
            return false;
        }
    } else if (remove_only) {
        *out = trimmed + "\n";
        return true;
    }

    servers.erase(std::remove_if(servers.begin(), servers.end(),
                                 [&](const JsonMember &m) { return m.key == server_key; }),
                  servers.end());
    if (!remove_only) {
        servers.push_back(JsonMember{server_key, server_val_json});
    }

    const std::string servers_str = format_mcp_servers_block(servers);
    if (mcp_idx >= 0) {
        root[static_cast<std::size_t>(mcp_idx)].raw_val = servers_str;
    } else {
        root.push_back(JsonMember{"mcpServers", servers_str});
    }

    std::ostringstream os;
    os << "{\n";
    for (std::size_t i = 0; i < root.size(); ++i) {
        os << "  " << json::quote(root[i].key) << ": " << root[i].raw_val;
        if (i + 1 < root.size()) os << ",";
        os << "\n";
    }
    os << "}\n";
    *out = os.str();
    return true;
}

std::string patch_codex_toml_config(const std::string &existing,
                                    const std::string &server_key,
                                    const std::string &command_val,
                                    bool remove_only) {
    const std::string hdr_exact = "[mcp_servers." + server_key + "]";
    const std::string hdr_sub   = "[mcp_servers." + server_key + ".";

    std::vector<std::string> kept;
    std::istringstream iss(existing);
    std::string line;
    bool skipping = false;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string t = line;
        std::size_t b = 0;
        while (b < t.size() && std::isspace(static_cast<unsigned char>(t[b]))) ++b;
        std::size_t e = t.size();
        while (e > b && std::isspace(static_cast<unsigned char>(t[e - 1]))) --e;
        t = t.substr(b, e - b);

        if (!t.empty() && t.front() == '[') {
            if (t == hdr_exact || t.rfind(hdr_sub, 0) == 0) {
                skipping = true;
                while (!kept.empty() && kept.back().empty()) kept.pop_back();
                continue;
            }
            skipping = false;
        }
        if (!skipping) {
            kept.push_back(line);
        }
    }

    while (!kept.empty() && kept.back().empty()) {
        kept.pop_back();
    }

    std::ostringstream os;
    for (const auto &l : kept) {
        os << l << "\n";
    }
    if (!remove_only) {
        if (!kept.empty()) os << "\n";
        os << hdr_exact << "\n"
           << "command = " << json::quote(command_val) << "\n"
           << "args = [\"mcp\"]\n";
    }
    return os.str();
}

enum class McpClientKind { Agy, Claude, Codex, Cursor, Gemini };

struct McpClientTarget {
    McpClientKind kind;
    const char *id;
    const char *display_name;
    fs::path config_path;
    bool detected = false;
};

std::vector<McpClientTarget> build_mcp_targets(const fs::path &home) {
    std::error_code ec;
    McpClientTarget agy{McpClientKind::Agy, "agy", "Antigravity",
                        home / ".gemini" / "config" / "mcp_config.json",
                        fs::exists(home / ".gemini" / "config", ec) || fs::exists(home / ".gemini", ec)};
    McpClientTarget claude{McpClientKind::Claude, "claude", "Claude Code",
                           home / ".claude.json",
                           fs::exists(home / ".claude.json", ec) || fs::exists(home / ".claude", ec)};
    McpClientTarget codex{McpClientKind::Codex, "codex", "Codex CLI",
                          home / ".codex" / "config.toml",
                          fs::exists(home / ".codex", ec)};
    McpClientTarget cursor{McpClientKind::Cursor, "cursor", "Cursor",
                           home / ".cursor" / "mcp.json",
                           fs::exists(home / ".cursor", ec)};
    McpClientTarget gemini{McpClientKind::Gemini, "gemini", "Gemini CLI",
                           home / ".gemini" / "settings.json",
                           fs::exists(home / ".gemini" / "settings.json", ec) || fs::exists(home / ".gemini", ec)};
    return {agy, claude, codex, cursor, gemini};
}

} // namespace

int cmd_mcp(const std::vector<std::string> &args,
            const std::string &explicit_store_dir,
            bool as_json) {
    if (args.empty()) {
        return run_mcp_server(explicit_store_dir);
    }

    const std::string &sub = args[0];
    if (sub == "-h" || sub == "--help" || sub == "help") {
        std::printf(
            "Usage:\n"
            "  cowgit mcp                                     Start stdio JSON-RPC 2.0 MCP server (19 tools)\n"
            "  cowgit mcp status [options]                    Inspect client MCP registration & runtime readiness\n"
            "  cowgit mcp install [targets...] [options]      Register cowgit MCP in agent configs\n"
            "  cowgit mcp uninstall [targets...] [options]    Remove cowgit MCP from agent configs\n"
            "  cowgit setup [targets...] [options]            Zero-friction onboarding alias (status / install)\n\n"
            "Targets (defaults to auto-detecting installed clients):\n"
            "  --agy       Antigravity (~/.gemini/config/mcp_config.json)\n"
            "  --claude    Claude Code (~/.claude.json)\n"
            "  --codex     Codex CLI (~/.codex/config.toml)\n"
            "  --cursor    Cursor (~/.cursor/mcp.json)\n"
            "  --gemini    Gemini CLI (~/.gemini/settings.json)\n"
            "  --all       All supported clients\n\n"
            "Options:\n"
            "  --command <path>   Override MCP binary command (default: cowgit)\n"
            "  --home <dir>       Override user home directory for config lookup\n"
            "  -n, --dry-run      Preview changes without modifying config files\n"
            "  --json             Machine-readable JSON output\n");
        return 0;
    }

    if (sub != "install" && sub != "uninstall" && sub != "status") {
        if (as_json) std::printf("{\"ok\":false,\"error\":%s}\n", json::quote("unknown mcp subcommand: " + sub).c_str());
        else std::fprintf(stderr, "cowgit: unknown mcp subcommand: %s\n", sub.c_str());
        return 2;
    }

    const bool status_only = (sub == "status");
    const bool remove_only = (sub == "uninstall");
    bool want_agy = false, want_claude = false, want_codex = false, want_cursor = false, want_gemini = false, want_all = false;
    bool dry_run = false;
    std::string command_val = "cowgit";
    std::string home_override;

    for (std::size_t i = 1; i < args.size(); ++i) {
        const std::string &a = args[i];
        if (a == "--agy") want_agy = true;
        else if (a == "--claude") want_claude = true;
        else if (a == "--codex") want_codex = true;
        else if (a == "--cursor") want_cursor = true;
        else if (a == "--gemini") want_gemini = true;
        else if (a == "--all") want_all = true;
        else if (a == "--dry-run" || a == "-n") dry_run = true;
        else if (a == "--command" && i + 1 < args.size()) command_val = args[++i];
        else if (a == "--home" && i + 1 < args.size()) home_override = args[++i];
        else if (a == "-h" || a == "--help") {
            return cmd_mcp({"help"}, explicit_store_dir, as_json);
        } else {
            if (as_json) std::printf("{\"ok\":false,\"error\":%s}\n", json::quote("unknown option: " + a).c_str());
            else std::fprintf(stderr, "cowgit: unknown option: %s\n", a.c_str());
            return 2;
        }
    }

    const fs::path home = home_override.empty() ? get_user_home_dir() : fs::path(home_override);
    if (home.empty()) {
        if (as_json) std::printf("{\"ok\":false,\"error\":\"cannot determine user home directory (USERPROFILE/HOME unset)\"}\n");
        else std::fprintf(stderr, "cowgit: cannot determine user home directory (USERPROFILE/HOME unset)\n");
        return 1;
    }

    const auto all_targets = build_mcp_targets(home);
    if (status_only) {
        const EngineDoctorInfo eng = engine_doctor();
        const fs::path env_tool = resolve_env_tool_script();
        const std::string plyfs_bin = resolve_plyfs_cli_binary();
        std::error_code pec;
        const bool plyfs_found = !plyfs_bin.empty() &&
            (fs::is_regular_file(fs::path(plyfs_bin), pec) ||
             run_process({plyfs_bin, "--version"}, {}, 5000).exit_code == 0);

        struct ClientStatus {
            std::string id;
            std::string name;
            std::string config_path;
            bool detected = false;
            bool configured = false;
        };
        std::vector<ClientStatus> statuses;
        for (const auto &t : all_targets) {
            std::string content;
            bool configured = false;
            if (read_text_file(t.config_path, &content)) {
                if (t.kind == McpClientKind::Codex) {
                    configured = content.find("[mcp_servers.cowgit]") != std::string::npos;
                } else {
                    configured = content.find("\"cowgit\"") != std::string::npos &&
                                 content.find("\"mcp\"") != std::string::npos;
                }
            }
            statuses.push_back({t.id, t.display_name, to_generic_string(t.config_path), t.detected, configured});
        }

        if (as_json) {
            std::printf("{\"ok\":true,\"action\":\"status\",\"tools_count\":19,"
                        "\"engine_ready\":%s,\"engine_default\":%s,"
                        "\"plyfs_cli_found\":%s,\"plyfs_bin\":%s,"
                        "\"env_tool_found\":%s,\"env_tool_path\":%s,\"clients\":[",
                        eng.ready ? "true" : "false",
                        json::quote(eng.default_frontend).c_str(),
                        plyfs_found ? "true" : "false",
                        json::quote(plyfs_bin).c_str(),
                        !env_tool.empty() ? "true" : "false",
                        json::quote(to_generic_string(env_tool)).c_str());
            for (std::size_t i = 0; i < statuses.size(); ++i) {
                if (i > 0) std::printf(",");
                std::printf("{\"id\":%s,\"name\":%s,\"config\":%s,\"detected\":%s,\"configured\":%s}",
                            json::quote(statuses[i].id).c_str(),
                            json::quote(statuses[i].name).c_str(),
                            json::quote(statuses[i].config_path).c_str(),
                            statuses[i].detected ? "true" : "false",
                            statuses[i].configured ? "true" : "false");
            }
            std::printf("]}\n");
        } else {
            std::printf("CowGit & PlyFS MCP Setup Status (19 tools)\n");
            std::printf("  engine    : %s (default=%s)\n", eng.ready ? "OK" : "NOT READY", eng.default_frontend.c_str());
            std::printf("  plyfs cli : %s (%s)\n", plyfs_found ? "OK" : "MISSING", plyfs_bin.c_str());
            std::printf("  env tool  : %s%s\n", env_tool.empty() ? "MISSING" : "OK",
                        env_tool.empty() ? "" : (" (" + to_generic_string(env_tool) + ")").c_str());
            std::printf("Clients:\n");
            for (const auto &st : statuses) {
                const char *tag = st.configured ? "configured" : (st.detected ? "detected" : "not_found");
                std::printf("  [%-10s] %-11s -> %s\n", tag, st.name.c_str(), st.config_path.c_str());
            }
            std::printf("Tip: run `cowgit setup --all` (or `cowgit setup --claude|--cursor|--codex|--gemini|--agy`) to register.\n");
        }
        return 0;
    }

    const bool explicit_any = want_agy || want_claude || want_codex || want_cursor || want_gemini || want_all;
    std::vector<McpClientTarget> selected;
    for (const auto &t : all_targets) {
        bool pick = want_all ||
                    (t.kind == McpClientKind::Agy && want_agy) ||
                    (t.kind == McpClientKind::Claude && want_claude) ||
                    (t.kind == McpClientKind::Codex && want_codex) ||
                    (t.kind == McpClientKind::Cursor && want_cursor) ||
                    (t.kind == McpClientKind::Gemini && want_gemini);
        if (!explicit_any) pick = t.detected;
        if (pick) selected.push_back(t);
    }

    if (selected.empty()) {
        const std::string msg = "no supported AI agent config directories detected under " +
                                to_generic_string(home) +
                                " (pass --agy, --claude, --codex, --cursor, --gemini, or --all)";
        if (as_json) {
            std::printf("{\"ok\":true,\"dry_run\":%s,\"targets\":[] ,\"note\":%s}\n",
                        dry_run ? "true" : "false", json::quote(msg).c_str());
        } else {
            std::printf("%s\n", msg.c_str());
        }
        return 0;
    }

    struct TargetOutcome {
        std::string id;
        std::string name;
        std::string config_path;
        std::string status;
    };
    std::vector<TargetOutcome> outcomes;

    for (const auto &t : selected) {
        std::string existing;
        const bool had_file = read_text_file(t.config_path, &existing);
        if (remove_only && !had_file) {
            outcomes.push_back({t.id, t.display_name, to_generic_string(t.config_path), "not_found"});
            continue;
        }

        std::string next_content;
        std::string err;
        if (t.kind == McpClientKind::Codex) {
            next_content = patch_codex_toml_config(existing, "cowgit", command_val, remove_only);
        } else {
            const std::string server_obj =
                (t.kind == McpClientKind::Claude)
                    ? ("{\"type\": \"stdio\", \"command\": " + json::quote(command_val) + ", \"args\": [\"mcp\"]}")
                    : ("{\"command\": " + json::quote(command_val) + ", \"args\": [\"mcp\"]}");
            if (!patch_mcp_json_config(existing, "cowgit", server_obj, remove_only, &next_content, &err)) {
                if (as_json) {
                    std::printf("{\"ok\":false,\"target\":%s,\"config\":%s,\"error\":%s}\n",
                                json::quote(t.id).c_str(),
                                json::quote(to_generic_string(t.config_path)).c_str(),
                                json::quote(err).c_str());
                } else {
                    std::fprintf(stderr, "cowgit: failed patching %s (%s): %s\n",
                                 t.display_name, to_generic_string(t.config_path).c_str(), err.c_str());
                }
                return 1;
            }
        }

        if (!dry_run && !write_text_file_atomic(t.config_path, next_content, &err)) {
            if (as_json) {
                std::printf("{\"ok\":false,\"target\":%s,\"config\":%s,\"error\":%s}\n",
                            json::quote(t.id).c_str(),
                            json::quote(to_generic_string(t.config_path)).c_str(),
                            json::quote(err).c_str());
            } else {
                std::fprintf(stderr, "cowgit: failed writing %s (%s): %s\n",
                             t.display_name, to_generic_string(t.config_path).c_str(), err.c_str());
            }
            return 1;
        }

        const std::string status = dry_run
                                       ? (remove_only ? "would_remove" : "would_install")
                                       : (remove_only ? "removed" : "installed");
        outcomes.push_back({t.id, t.display_name, to_generic_string(t.config_path), status});
    }

    if (as_json) {
        std::printf("{\"ok\":true,\"action\":%s,\"dry_run\":%s,\"command\":%s,\"targets\":[",
                    json::quote(sub).c_str(),
                    dry_run ? "true" : "false",
                    json::quote(command_val).c_str());
        for (std::size_t i = 0; i < outcomes.size(); ++i) {
            if (i > 0) std::printf(",");
            std::printf("{\"id\":%s,\"name\":%s,\"config\":%s,\"status\":%s}",
                        json::quote(outcomes[i].id).c_str(),
                        json::quote(outcomes[i].name).c_str(),
                        json::quote(outcomes[i].config_path).c_str(),
                        json::quote(outcomes[i].status).c_str());
        }
        std::printf("]}\n");
    } else {
        for (const auto &o : outcomes) {
            std::printf("[%s] %-11s -> %s\n",
                        o.status.c_str(), o.name.c_str(), o.config_path.c_str());
        }
    }
    return 0;
}

int run_mcp_server(const std::string &explicit_store_dir) {
    std::string msg;
    bool use_cl = false;
    while (read_mcp_message(&msg, &use_cl)) {
        std::string method;
        json::get_string(msg, "method", &method);
        std::string id_raw;
        const bool has_id = extract_json_id(msg, &id_raw);

        if (method == "notifications/initialized" || !has_id) {
            continue; // JSON-RPC notification: no reply
        }

        if (method == "initialize") {
            const std::string resp =
                "{\"jsonrpc\":\"2.0\",\"id\":" + id_raw + ",\"result\":{"
                "\"protocolVersion\":\"2024-11-05\","
                "\"capabilities\":{\"tools\":{}},"
                "\"serverInfo\":{\"name\":\"cowgit\",\"version\":" +
                json::quote(COWGIT_VERSION_STRING) + "}}}";
            write_mcp_message(resp, use_cl);
            continue;
        }

        if (method == "ping") {
            write_mcp_message("{\"jsonrpc\":\"2.0\",\"id\":" + id_raw + ",\"result\":{}}", use_cl);
            continue;
        }

        if (method == "tools/list") {
            write_mcp_message("{\"jsonrpc\":\"2.0\",\"id\":" + id_raw + ",\"result\":" +
                              build_tools_list_json() + "}", use_cl);
            continue;
        }

        if (method == "tools/call") {
            std::string params;
            std::string tool_name;
            std::string args_obj = "{}";
            if (extract_json_object(msg, "params", &params)) {
                json::get_string(params, "name", &tool_name);
                extract_json_object(params, "arguments", &args_obj);
            }
            const std::string result = handle_tool_call(tool_name, args_obj, explicit_store_dir);
            write_mcp_message("{\"jsonrpc\":\"2.0\",\"id\":" + id_raw + ",\"result\":" + result + "}", use_cl);
            continue;
        }

        write_mcp_message(
            "{\"jsonrpc\":\"2.0\",\"id\":" + id_raw +
            ",\"error\":{\"code\":-32601,\"message\":" + json::quote("Method not found: " + method) + "}}",
            use_cl);
    }
    return 0;
}

} // namespace cowgit
