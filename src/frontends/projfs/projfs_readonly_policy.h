#pragma once

#include "projfs_min.h"

namespace fastfs::projfs {
// READ_ONLY 是视图写策略，不改变用户可见性或原有 Windows DACL。
inline DWORD readonly_attributes(DWORD attributes, bool directory, bool readonly)
{
    if (!readonly || directory) return attributes;
    return (attributes & ~FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_READONLY;
}

#ifndef FILE_ATTRIBUTE_OFFLINE
#define FILE_ATTRIBUTE_OFFLINE 0x00001000u
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
#define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x00400000u
#endif

// 远端冷文件在 Windows ProjFS 下标记 OFFLINE + RECALL_ON_DATA_ACCESS，
// 配合目录元数据和只读属性，向 Windows Defender / SearchIndexer / Explorer 提示
// 避免自动触发冷数据全量拉取与缩略图风暴。
inline DWORD remote_cold_attributes(DWORD attributes, bool directory, bool remote_cold)
{
    if (!remote_cold || directory) return attributes;
    return (attributes & ~FILE_ATTRIBUTE_NORMAL) |
           FILE_ATTRIBUTE_OFFLINE |
           FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
}

inline bool readonly_notification_denied(bool readonly, PRJ_NOTIFICATION notification)
{
    if (!readonly) return false;
    switch (notification) {
    case PRJ_NOTIFICATION_PRE_DELETE:
    case PRJ_NOTIFICATION_PRE_RENAME:
    case PRJ_NOTIFICATION_PRE_SET_HARDLINK:
    case PRJ_NOTIFICATION_FILE_PRE_CONVERT_TO_FULL:
        return true;
    default:
        return false;
    }
}
} // namespace fastfs::projfs
