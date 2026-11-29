/**
 * 虚拟目录（文件夹）公共工具
 *
 * 本系统的「文件夹」不是独立实体，而是 files.name 里的相对路径前缀：
 *   上传 home-image/background1.jpg → 该文件属于目录 "home-image"
 * 这样无需额外的目录表，也天然支持多层嵌套；分享/下载时按前缀聚合即可。
 */

import type { Env } from "./types";

/** 目录 MIME 标记（不走在线预览、下载按 zip 处理） */
export const FOLDER_MIME = "application/x-directory";

/** 目录相对路径 → 文件名前缀（统一补一个结尾斜杠，去掉首尾多余斜杠） */
export function folderPrefix(path: string): string {
  const p = String(path || "").replace(/^\/+|\/+$/g, "");
  return p ? p + "/" : "";
}

export interface FolderFileRow {
  id: string;
  key: string;
  name: string;
  size: number;
  mime: string;
}

/** 列出某目录下的所有文件（含子目录），按路径排序 */
export async function listFolderFiles(env: Env, folderPath: string): Promise<FolderFileRow[]> {
  const prefix = folderPrefix(folderPath);
  if (!prefix) return [];
  const { results } = await env.db
    .prepare("SELECT id, key, name, size, mime FROM files WHERE substr(name, 1, ?1) = ?2 ORDER BY name")
    .bind(prefix.length, prefix)
    .all<FolderFileRow>();
  return results ?? [];
}
