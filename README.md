# 本地协作字幕编辑器

一套无第三方依赖的本地双目录协作编辑器。馆内目录同时保存公开台词与私有旁注；合作社目录和交换包只包含经过白名单导出的公开数据。

## 选定的撤销权方案

采用题目中的第二种方案：

> **交付时给合作社分出一条自主的公开编辑史。**

具体权限是：

- 合作社端可以在断线时编辑、`undo`、`redo` **本人的公开操作**，这些操作有独立的 `PUB-C-####` 编号。
- 已交付公开分支的撤回权归合作社分支：它可用 `withdraw-delivered` 追加一笔新的合作社公开撤回；历史不会被馆内远程抹掉。
- 馆内对**尚未交付**的混合笔可以整笔撤销，公开字句和私有旁注在一次本地裁定中一起回退。
- 混合笔的公开半笔一旦交付并确认，馆内不能再把整笔事务从共同历史中抹除。馆内撤混合笔时：
  - 私有半笔在馆内撤销；
  - 同时生成一笔**新的、独立编号的公开订正提案**；
  - 该提案回到合作社端，按最后确认的共同公开底稿做三方合并。
- 合并始终只看公开锚点和公开字符区间，不读取、不导出私有旁注或其全文偏移。

这保留了合作社离线撤销/重做的确定性；代价是馆内已交付混合笔不再有跨边界的原子整笔撤销，只能做公开订正。

## 一键验证

```bash
bash ./demo.sh
```

它会运行：

1. 11 个单元测试；
2. 37 项内置端到端断言，生成在 `demo-run/`；
3. 独立进程的 CLI 场景，生成在 `cli-run/`。

只运行内置场景：

```bash
python3 -m collab_editor demo --root ./demo-run
cat ./demo-run/DEMO-REPORT.md
```

只运行两条同文句的真实 CLI 流程：

```bash
bash examples/scenario.sh ./cli-run
```

## 小场归档：过期词句与恢复演练

题目要求在两条保留路线中选一条并实测提前终止、恢复归档。这里选择第一条：

> **按场次、段落和期限分别封密；提前终止后销毁应用仍可取用的段密钥，恢复卷只带密文、查字索引密文和无正文对账小单。**

这比逐个改写所有历史副本更符合“解密链副本必须清点”的要求：旧备份里可以保留密文，但没有随卷恢复的密钥或仍有效授权就不能还原词句。另一条“隔离短存影印区 + 到期物理清退索引/缓存/旧备份正文”的路线没有采用；它查询直接，但副本增多后清点和到期清退更慢。

运行完整教学演练（全部使用虚构短句和显式模拟时间）：

```bash
bash examples/archive_retention.sh ./archive-drill
```

演练固定的期限与节拍是：

- 未签的虚构原稿 `灯未亮，稿待签。` 先放入 `./archive-drill/supplement-desk/` 补证桌；它不进入封存台账，归档读本/索引/导出按 `unknown_session` 拒绝。
- `2026-12-01 11:00 (+08:00)`：第一拍，伙伴确收且可重开的初版入馆；有效领取证和当拍票据可读原话、查字索引。
- `2026-12-02 11:30 (+08:00)`：管理员生成只含密文与对账记录的恢复卷；卷内不含 `.key`、明文令牌或有效领取证。
- `2026-12-02 12:00 (+08:00)`：第二拍，档案所旧账负责人林九登记本场提前结案；撤销本场票据，安全覆写并删除初版和签版的两把段密钥。
- `2026-12-03 10:00 (+08:00)`：第三拍。常态场仍在全文期限内；提前结案场即使回到初版也只能得到具名场号、人工先审任务号 `TASK-E02-提前结案对账` 和真实办结标记。已到期签版同样只回场号与原有 `COMP-E02-初版确收` 办结记录。
- 常态场全文保留到 `2026-12-03 23:59:59 (+08:00)`；从 `2026-12-04 00:00 (+08:00)` 起只留非正文任务号和办结标记，演练在 `2026-12-04 09:00` 验证并销毁常态段密钥。

演练会通过以下应用控制路径做同一期限检查：

```bash
# 普通协作读本遇到 retention-guard 后改走归档策略
./collab text --root ./archive-drill/collab/early-coop \
  --archive-token "$TICKET" --as-of 2026-12-03T10:00:00+08:00

# 归档读本、查字索引、归档导出
./collab archive read --root ./archive-drill/archive \
  --session SCN-TEACH-EARLY-02 --segment SEG-E02-INIT \
  --at 2026-12-03T10:00:00+08:00
./collab archive index --root ./archive-drill/archive \
  --session SCN-TEACH-EARLY-02 --segment SEG-E02-INIT --char 幕 \
  --at 2026-12-03T10:00:00+08:00
./collab archive export --root ./archive-drill/archive \
  --session SCN-TEACH-EARLY-02 --segment SEG-E02-INIT \
  --at 2026-12-03T10:00:00+08:00

# 用终止前准备的恢复卷重装；恢复时剪除在恢复时点仍有效的票据
./collab archive restore \
  --volume ./archive-drill/volumes/recovery-volume.tar \
  --target ./archive-drill/restored/archive \
  --at 2026-12-03T10:00:00+08:00
```

恢复后，同一已过期票据在恢复出的读本/索引/导出上均返回退出码 `3` 和无正文对账单；仍有效的常态票据副本会在恢复时被剪除，因此得到 `unknown_ticket`。演练最后安全删除应用生成的明文创作者目录，并扫描整个 `archive-drill/`（含 tar 和恢复目录），确认虚构正文、签版正文和明文令牌均无残留。报告在：

```text
./archive-drill/reports/drill-report.json
```

不同场次即使都使用稳定锚点名 `A1`，也按 `session_id + segment_id + version_id + anchor_id` 做范围和密文 AAD 绑定；不能用 `SCN-TEACH-NORMAL-01` 的票据或密钥读 `SCN-TEACH-EARLY-02`。读者此前已另行合法取走的文件不属于应用可追回范围；本演练只清点和清除应用自身生成的目录、索引、导出、短存与备份副本。

## 目录与信任边界

```text
museum/
  collab.json
  doc.json                 # 公开锚点和公开文本
  history.json             # 公开史
  public.txt               # 可发出的公开稿
  outbox/                  # 白名单公开包
  reports/                 # 公开合并答复
  conflicts/               # 公开冲突单
  private/                 # 0700
    private.json           # 旁注、全文位置、内部 MX/PV 序号和混合事务映射

coop/
  collab.json
  doc.json
  history.json             # 交付后自主的公开史
  stacks.json              # 本人 undo/redo 栈，只含公开 span
  undo-policy.json
  outbox/ reports/ conflicts/

exchange/
  *.json                   # 双方实际交换的公开包/答复
```

真正不能给对方读的是 `museum/private/`。合作社目录、`exchange/`、馆内 `outbox/`、公开报告和冲突单都可接受隐私扫描：

```bash
python3 -m collab_editor audit \
  --external ./cli-run/coop \
  --external ./cli-run/exchange \
  --external ./cli-run/museum/outbox \
  --canary '你的私有旁注特征串'
```

## 两条同文句的操作方式

初始化时给两句相同文字分配不同的稳定公开锚点，例如 `A1`、`A2`。因此“改第二句”不会因为字符串相同而误中第一句；私有旁注挂在 `A1` 上，也不会用会漂移的绝对全文偏移去改写公开稿。

```bash
./collab init --root /tmp/page/museum --role museum --author museum \
  --anchor 'A1=潮水退回桥下。' \
  --anchor 'A2=潮水退回桥下。'

./collab deliver --from /tmp/page/museum --to /tmp/page/coop \
  --packet /tmp/exchange/delivery.json

./collab edit --root /tmp/page/coop --anchor A2 \
  --old '潮水退回桥下。' --text '潮水漫过桥下。'
./collab undo --root /tmp/page/coop
./collab redo --root /tmp/page/coop
./collab push --root /tmp/page/coop --out /tmp/exchange/coop.json

./collab note --root /tmp/page/museum --anchor A1 \
  --text '私有双关考证，不能出门'
./collab merge --root /tmp/page/museum \
  --packet /tmp/exchange/coop.json \
  --answer-out /tmp/exchange/answer.json
```

合并答复中的 `affected_locations` 只包含公开锚点和锚点内字符位置，例如：

```json
{
  "anchor": "A2",
  "base_start": 2,
  "base_end": 4,
  "before": "退回",
  "after": "漫过"
}
```

随后馆内可在旁注所属的同一公开锚点 `A1` 改一个字：

```bash
./collab edit --root /tmp/page/museum --anchor A1 \
  --old '潮水退回桥下。' --text '潮光退回桥下。'
./collab push --root /tmp/page/museum --peer coop \
  --out /tmp/exchange/museum.json
./collab merge --root /tmp/page/coop --packet /tmp/exchange/museum.json
```

该答复只会指出 `A1` 的一处公开 hunk；私有注不会变成第二个位置，也不会制造公共冲突。

## 同一行被双方各自切开

初始公开锚点 `L1 = 一二三四五六七八`，双方离线分别在第 2、5 个字符处插入换行：

```text
共同底稿：一二三四五六七八
馆内切点：一二 / 三四五六七八
合作切点：一二三四五 / 六七八
合并结果：一二
          三四五
          六七八
```

合并器以最后确认的共同公开底稿为 base 做三方 span 合并。不同偏移的切点会同时保留；完全相同的切点和相同插入会幂等合并；同一点插入不同文本或重叠替换会生成一张公开冲突单，指出唯一的锚点和字符区间。

冲突单位于 `conflicts/CF-####.json` 和 `.txt`，可选择：

```bash
./collab resolve --root <workspace> --conflict CF-0001 --choice ours
./collab resolve --root <workspace> --conflict CF-0001 --choice theirs
```

## 混合修改

```python
from collab_editor import Workspace

museum = Workspace("./museum")
result = museum.mixed_edit(
    "A1",
    "新的公开句子",
    "新的私有旁注或对原旁注的修订",
    old="旧的公开句子",
    note_id="NT-0001",       # 可选：修订既有旁注
)

# 未交付：整笔撤销。
museum.undo_mixed(result["internal_id"])
```

若公开半笔已经交付并确认，再次调用 `undo_mixed` 会返回：

```json
{
  "policy": "public-correction-proposed",
  "public_correction": {
    "kind": "correction",
    "corrects": "PUB-M-0001"
  }
}
```

外部包经过 `privacy.public_op_view()` 白名单构造，不会复制内部对象，因此不会带出：

- `MX-####` / `PV-####` 内部编号；
- 旁注正文或 `annotations` 字段；
- `full_text_start` / `full_text_end`；
- `internal_seq`、纯私有操作次数或私有计数；
- 馆内混合事务到公开操作的映射。

公开编号只数公开变化；纯私有注不占用、不断开公开编号。

## 主要模块

- `collab_editor/document.py`：稳定锚点公开文档和 span 编辑。
- `collab_editor/merge.py`：只依赖公开 base/local/remote 的三方合并。
- `collab_editor/workspace.py`：目录存储、undo/redo、交付、包、确认、冲突和混合事务策略。
- `collab_editor/privacy.py`：白名单导出与泄漏扫描。
- `collab_editor/demo.py`：题目场景的可执行断言。
- `collab_editor/archive.py`：按段/期限封密、票据授权、期限策略、密钥销毁、对账小单、恢复卷与路径扫描。
- `collab_editor/archive_drill.py`：小场归档提前终止与恢复的端到端教学演练。
- `tests/test_collab_editor.py`：回归测试。
- `tests/test_archive_retention.py`：封密绑定和完整归档演练测试。

## 非目标

这是本地文件协作原型，不提供实时 CRDT 协同、服务端鉴权或恶意同机用户隔离。若要把目录边界变成操作系统级保密边界，应以另一个低权限用户运行合作社端，只通过权限受限的 `exchange/` 交换包，并且不要共享整个馆内目录。
