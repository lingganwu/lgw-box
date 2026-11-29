## 改了什么

<!-- 一句话说清本次 PR 的改动 -->

## 为什么改

<!-- 对应的 issue / 审核条目编号，如 #12；没有 issue 就写原因 -->

## 怎么验证

<!-- 列出你跑过的验证，如：bash -n install.sh、python3 -m py_compile panel/server.py、面板 --init-only 冒烟、sing-box check -->

- [ ] `bash -n install.sh modules/*.sh` 通过
- [ ] `python3 -m py_compile panel/server.py` 通过
- [ ] 面板 `--init-only` 冒烟通过（如改了 panel/server.py）
- [ ] `sing-box check` 通过（如改了配置生成逻辑）

## 检查清单

- [ ] 没有把密钥、Token、密码写进代码或文档
- [ ] 没有改 HY2 上下行映射（老板已裁决：不改）
- [ ] README 与代码行为一致（如改了行为，同步更新了文档）
- [ ] 破坏性操作（重装 Reality、删节点、卸载）有确认提示或备份
