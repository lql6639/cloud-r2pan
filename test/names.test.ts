import { test } from "node:test";
import assert from "node:assert/strict";
import { sanitizeName, virtualPathOf, MAX_SEGMENT_LEN } from "../src/names.ts";
import { folderPrefix } from "../src/folders.ts";

test("sanitizeName: 保留目录层级", () => {
  assert.equal(sanitizeName("a/b/c.txt"), "a/b/c.txt");
  assert.equal(sanitizeName("/a//b.txt"), "a/b.txt");
});

test("sanitizeName: 阻止目录穿越", () => {
  assert.equal(sanitizeName("../../etc/passwd"), "etc/passwd");
  assert.equal(sanitizeName("a/./b"), "a/b");
  assert.equal(sanitizeName(".."), "unnamed");
});

test("sanitizeName: 反斜杠视为分隔符", () => {
  assert.equal(sanitizeName("a\\b\\c.txt"), "a/b/c.txt");
});

test("sanitizeName: 去掉控制字符与首尾空白", () => {
  assert.equal(sanitizeName("a\u0000b\u001f .txt"), "ab .txt");
  assert.equal(sanitizeName("  name.txt  "), "name.txt");
});

test("sanitizeName: 单段超长按段截断", () => {
  const long = "x".repeat(200);
  assert.equal(sanitizeName(long).length, MAX_SEGMENT_LEN);
});

test("sanitizeName: 空值兜底", () => {
  assert.equal(sanitizeName(""), "unnamed");
  assert.equal(sanitizeName("/"), "unnamed");
});

test("virtualPathOf: 补前导斜杠", () => {
  assert.equal(virtualPathOf("a/b.png"), "/a/b.png");
  assert.equal(virtualPathOf("/a/b.png"), "/a/b.png");
});

test("folderPrefix: 统一结尾斜杠", () => {
  assert.equal(folderPrefix("demo"), "demo/");
  assert.equal(folderPrefix("/demo/"), "demo/");
  assert.equal(folderPrefix(""), "");
});
