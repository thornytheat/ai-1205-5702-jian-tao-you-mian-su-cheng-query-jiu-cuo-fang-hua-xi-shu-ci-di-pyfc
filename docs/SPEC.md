# 技术规格与数据契约 (`SPEC.md`)

## 1. 模块间数据结构契约

1. `glaze_dialect_parser.contracts`
   - `DialectToken(token_id, category, canonical_hint, normalized_text, raw_slice, raw_start, raw_end, confidence, numeric_value, comparator)`
   - 字符对齐不变量：任意词元满足 `raw_query[raw_start:raw_end] == raw_slice`，组合重音符号归并到其基础码位区间，全半角兼容展开（如 `Ｒ１１`、`０．５％`）回指源字符串闭开区间。
2. `slip_rating_norm.contracts`
   - `SlipAbsorptionProfile(din_grade, din_rank, barefoot_grade, barefoot_rank, estimated_ptv, iso_absorption_band, absorption_pct, absorption_bound_expr, equivalence_formula, conflicts)`
   - 保守裁决规则：当文本声称等级（如 `R11`）与实测摆锤 `PTV` 或坡度角折算等级冲突时，取物理下界 `min(ranks)` 并记录 `SLIP_SIGNAL_CONFLICT_CONSERVATIVE_MIN`。
3. `tile_alias_lattice.contracts`
   - `AliasRule(src, dst, weight, slot)`，其中 `slot ∈ {BODY, FINISH, ABSORPTION, SLIP, ZONE}`。
   - `RewriteHypothesis(canonical_tokens, bio_tags, slot_assignments, raw_log_score, length_normalized_score, equivalence_expression, valid_transitions)`。
4. `wetzone_ban_guard.contracts`
   - `WetZonePolicy(policy_id, zone, min_din_grade, min_barefoot, max_absorption_pct, effective_from, effective_to, priority)`，生效时间窗定义为半开区间 `[effective_from, effective_to)`。
   - `WetZoneBanOrder(allowed, ban_order_id, ban_title, zone, applied_policy_id, violated_clauses, ...)`，违规时 `ban_title = "湿区低防滑禁代单"`。
5. `porosity_fit_ranker.contracts`
   - `PorosityRankResult(query_id, edition_id, config_hash, temperature, free_energy, ood_energy_threshold, ood_rejected, abstained, rejection_reason, top_confidence, candidates)`。
6. `tile_lexicon_rollout.contracts`
   - `CanaryRouteDecision(routing_key, bucket, canary_pct, selected_edition_id, selected_version, config_hash, is_canary)`。
   - `RolloutPropagationReceipt(action, edition_id, version, config_hash, canary_pct, evicted_caches, audit_entry_id)`。
7. `ceramic_audit_vault.contracts`
   - `VaultAuditEntry(seq_id, entry_id, event_type, edition_id, config_hash, query_id, verdict, payload, prev_hash, entry_hash, created_at)`。
8. `ceramic_audit_governance.contracts`（审计核验治理扩展）
   - `RollbackFence(fence_seq, fence_id, action, target_edition_id, withdrawn_edition_id, target_config_hash, withdrawn_config_hash, pointer_version_before, pointer_version_after, audit_entry_id, audit_seq_id, reason, created_at)`：回滚提交时在同一指针事务后写入的逻辑屏障，是并发回执裁决的排序边界。
   - `ComputedReceipt(receipt_id, query_id, edition_id, edition_version, config_hash, rule_fingerprint, applied_policy_id, ban_order_id, verdict, pinned_pointer_version, pin_bucket, candidate_spec, result_payload, status, adjudication, fence_id, audit_entry_id, ...)`：已算完但尚未落账的回执，固定路由时刻的指针世代与规则内容指纹。
   - `ReceiptAdjudication(receipt_id, decision ∈ {VALID, INVALID}, reason_code, basis[], fence_id, rule_version)` 与 `AdjudicationReport(total, valid_count, invalid_count, decisions[])`。
   - `RuleVersionTrace(found, ledger_entry, rule_version(edition_id/version/config_hash/rule_fingerprint/applied_policy_id/policy_snapshot/candidate_spec), recognition_status, order_recognizable, rule_currently_effective, chain_valid, policy_window, current_edition, edition_versions, fences, basis[])`。
   - `BanReproductionReport(matches, differences[], original_ban_order, reproduced_ban_order, replay_used_pinned_snapshot, trace)`；`RollbackMisuseReport(misused_documents[MisuseDocument], pre_fence_documents[], misused_receipts[], fence, basis[])`。
   - 规则内容指纹 `rule_fingerprint = SHA256("ceramic-rule-content-v1|" + canonical({alias_rules, wetzone_policies}))`，排除 `canary_pct/version/status` 等流量参数；仅调放量比例时该指纹不变，检索纠错格网与湿区策略索引按 `(edition_id, rule_fingerprint)` 内容寻址复用。

## 2. 核心数学公式与数值容限

1. **Wu 长度归一化束搜索得分**：
   $$\text{score}_{\text{norm}}(h) = \frac{\sum_{t=1}^{L} (\log w_t + \text{bonus}_t)}{\left(\frac{5 + L}{6}\right)^{\alpha}}, \quad \alpha = 0.65$$
2. **数值稳定温度缩放 Softmax（相对 80 位 Decimal Oracle 最大误差 `< 1e-6`）**：
   $$m = \max_i \frac{z_i}{T}, \quad P(y=i \mid x) = \frac{\exp(z_i/T - m)}{\sum_j \exp(z_j/T - m)}, \quad T > 0$$
3. **Helmholtz 自由能 OOD 判别**：
   $$E(x; T) = -T \left(m + \log \sum_j \exp\left(\frac{z_j}{T} - m\right)\right)$$
   当 `has_ceramic_signal == False` 或 `E(x; T) > ood_energy_threshold`（默认 `-1.35`）时，置 `ood_rejected = True` 与 `abstained = True`。
4. **期待校准误差 (ECE)**：
   $$\text{ECE} = \sum_{b=1}^{B} \frac{|B_b|}{N} \left|\text{acc}(B_b) - \text{conf}(B_b)\right|$$
5. **ISO 10545-3 吸水率精确分区（基于 `Decimal` 边界判定）**：
   - `BIa`: $0 \le E \le 0.5\%$
   - `BIb`: $0.5\% < E \le 3.0\%$
   - `BIIa`: $3.0\% < E \le 6.0\%$
   - `BIIb`: $6.0\% < E \le 10.0\%$
   - `BIII`: $E > 10.0\%$
6. **DIN 51130 半开斜坡角区间**：
   - `R9`: $[6^\circ, 10^\circ)$，`R10`: $[10^\circ, 19^\circ)$，`R11`: $[19^\circ, 27^\circ)$，`R12`: $[27^\circ, 35^\circ)$，`R13`: $[35^\circ, +\infty)$。
7. **确定性灰度分流桶**：
   $$\text{bucket} = \text{int}(\text{SHA256}(\text{canary\_edition\_id} + \text{":"} + \text{routing\_key})[:8], 16) \bmod 100$$

## 3. 退化与异常原因码

| 原因码 / 异常 | 触发模块 | HTTP 状态码 | 含义 |
|---|---|---|---|
| `NO_CERAMIC_TOKENS_DETECTED` | `glaze_dialect_parser` | `200` (传递至 OOD 拒识) | 输入不包含有效建陶词元 |
| `SLIP_SIGNAL_CONFLICT_CONSERVATIVE_MIN` | `slip_rating_norm` | `200` | 文本防滑等级高于实测 PTV/坡度角，按最小值兜底 |
| `ALIAS_CYCLE_DETECTED` | `tile_alias_lattice` | `422` | 别名图存在自环或强连通分量环 |
| `STALE_CACHE_REJECTED` | `tile_alias_lattice` | `409` | 调用方传入过期配置哈希 |
| `WETZONE_POLICY_WINDOW_OVERLAP` | `wetzone_ban_guard` | `422` | 同湿区存在重叠半开生效时间窗 |
| `LOW_SLIP_RATING_BANNED` / `HIGH_POROSITY_BANNED` | `wetzone_ban_guard` | `200` (签发禁代单) | 湿区防滑或吸水率不达标 |
| `OOD_HIGH_FREE_ENERGY` | `porosity_fit_ranker` | `200` (`abstained=true`) | 自由能高于门限，拒绝推荐 |
| `STALE_VERSION_CONFLICT` | `tile_lexicon_rollout` | `409` | 乐观锁 `expected_version` 与库内版本不匹配 |
| `BROKEN_HASH_CHAIN_AT` | `ceramic_audit_vault` | `200` (`chain_valid=false`) | 审计台账记录被修改或断链 |
| `PINNED_BEFORE_ROLLBACK_BARRIER` | `ceramic_audit_governance` | `200` (`decision=VALID`) | 回执路由固定的 `pointer_version` 早于回滚屏障世代，属并发窗口内按当时有效规则算出的有效回执 |
| `POST_ROLLBACK_WITHDRAWN_RULE` | `ceramic_audit_governance` | `200` (`decision=INVALID`) | 回滚屏障生效后回执仍固定已撤下版本，判定为误用撤下规则 |
| `RULE_CONTENT_STILL_EFFECTIVE` | `ceramic_audit_governance` | `200` (`decision=VALID`) | 回执使用回滚目标基线或未被撤下的版本，规则仍生效 |
| `RECOGNIZED_WITHDRAWN_BY_ROLLBACK` | `ceramic_audit_governance` | `200` (`order_recognizable=true`, `rule_currently_effective=false`) | 禁代单所用规则版本已被回滚撤下，但台账快照保证原判可识别、可复现 |
| `RULE_CONTENT_CACHE_REUSED` | `tile_alias_lattice` / `wetzone_ban_guard` | `200` (`cache_hit=true`) | 仅调整放量比例且规则正文指纹不变，复用已编译改写格网/策略索引 |

## 4. 审计核验治理接口与并发裁决语义

新增 HTTP 接口（均在 `server.py` 路由目录中登记）：

| 方法 | 路径 | 职责 |
| --- | --- | --- |
| `GET` | `/api/v1/ceramic/audit/ban-trace`（别名 `/audit/ban-order`、`/audit/ban-verify`） | 按 `ban_order_id` / `query_id` / `entry_id` 查清禁代单所用 `edition_id/version/config_hash/rule_fingerprint/policy_id` 与策略快照，给出 `recognition_status`、是否仍可认/仍生效及逐条依据 |
| `POST` | `/api/v1/ceramic/audit/ban-reproduce`（别名 `/audit/reproduce-order`） | 用台账内不可变规则快照与候选规格确定性重放湿区裁决，比对 `ban_order_id/allowed/applied_policy_id/violated_clauses` |
| `GET` | `/api/v1/ceramic/audit/receipts?status=&limit=` | 列出已算完回执及其裁决状态 |
| `POST` | `/api/v1/ceramic/audit/receipts/register` | 登记一条计算完成、尚未落账的回执（含路由世代与规则指纹） |
| `POST` | `/api/v1/ceramic/audit/receipts/adjudicate`（别名 `/audit/verify-receipts`） | 对待落账回执按回滚屏障裁决，返回 `VALID/INVALID`、原因码与排序依据；`commit_valid=true` 可把有效回执补写入哈希链，`record_misuse=true` 为无效回执写入 `RULE_MISUSE_DETECTED` 事件 |
| `POST` | `/api/v1/ceramic/audit/receipts/commit` | 将单条已裁决有效回执落账为 `QUERY_EVALUATED` |
| `GET` | `/api/v1/ceramic/audit/rollback-misuse`（别名 `/audit/misuse`） | 点名回滚屏障后仍使用撤下版本的询单/禁代单（`misused_documents` 含 query_id/entry_id/ban_order_id/证据），并单列屏障前合法历史单据 |
| `GET` | `/api/v1/ceramic/audit/governance`（别名 `/audit/verification`） | 聚合哈希链校验、回滚屏障、回执状态计数与最新误用扫描 |

裁决线性化规则：回滚在 SQLite WAL 事务内把指针 `pointer_version` 加一并写入 `rule_fences`（含 `withdrawn_edition_id` 与屏障后世代），随后追加 `ROLLOUT_CHANGE` 台账事件并回填 `audit_seq_id`。回执在路由时刻记录 `pinned_pointer_version`；裁决时：

1. 回执版本 ≠ 屏障撤下版本且等于目标基线 → `VALID / RULE_CONTENT_STILL_EFFECTIVE`；版本不在撤下范围 → `VALID / EDITION_NOT_WITHDRAWN`。
2. 回执使用撤下版本且 `pinned_pointer_version < fence.pointer_version_after` → `VALID / PINNED_BEFORE_ROLLBACK_BARRIER`（规则选择早于回滚提交，结果为当时有效回执，可带依据落账）。
3. `pinned_pointer_version >= fence.pointer_version_after` → `INVALID / POST_ROLLBACK_WITHDRAWN_RULE`，进入误用名单。
4. 缺少逻辑世代时回退到 `computed_at` 与屏障提交时间戳比较。

可复现性不变量：`resolve_query` 写入的每条 `QUERY_EVALUATED` 载荷均含 `rule_provenance`（版本号、完整 `config_hash`、`rule_fingerprint`、命中策略快照、候选物理规格、原始 `WetZoneBanOrder`）；`lexicon_edition_versions` 另存每次发布的不可变版本快照。因此词典改过任意多版后，`reproduce_ban_order` 仍以同一确定性算法重放出相同 `ban_order_id` 与违规子句。
