import ael
import ael.impl
import ael.ref

ael.Component("language") {
    uses = [ref.component("proof"), ref.component("timing")]
    title = "PX 规格与候选搜索"
    statement = "解析 .px 的条件和规则，按集合包含关系给出最小补充方案。main.rs 同时承担 CLI 分派。"
}
impl.Bind(ref.component("language")) {
    owns = [impl.glob("src/main.rs"), impl.glob("src/labels.rs")]
}

ael.Component("proof") {
    uses = [ref.component("language")]
    forbids = [ael.Forbid(ref.component("timing")) {
        per = [ref.decision("proof_before_execution")]
        reason = "检查一份推导时不得借用计时工具的执行结果来补齐前提。"
    }]
    title = "PX 推导检查器"
    statement = "从给定规格独立核对推导，区分已有条件和假定条件。"
}
impl.Bind(ref.component("proof")) { owns = [impl.glob("src/proof.rs")] }

ael.Component("timing") {
    uses = [ref.component("language"), ref.component("proof")]
    title = "计时实验"
    statement = "处理计时绑定、单位校准、候选判据、问题树与判定比较。"
}
impl.Bind(ref.component("timing")) {
    owns = [impl.glob("src/binding.rs"), impl.glob("src/handoff.rs"), impl.glob("src/judgment.rs")]
}

ael.Component("playground") {
    uses = [ref.component("language"), ref.component("proof"), ref.component("timing")]
    title = "离线试验台"
    statement = "浏览器通过 WASM 调用同一套 PX 函数。"
}
impl.Bind(ref.component("playground")) {
    owns = [impl.glob("src/web.rs"), impl.glob("web/**")]
}

ael.Requirement("independent_check") {
    title = "离线核对交接推导"
    statement = "接手者能核对指定推导，看到还需假定的条件，无须执行工具或搜索所有替代方案。"
}

ael.Decision("proof_before_execution") {
    title = "先核对推导，再运行绑定"
    statement = "由调用者传入规格和推导。静态核对只输出依赖，计时实验另行运行。"
    rationale = "工具本次恰好运行成功，不能说明推导中遗漏的条件已经成立。"
    motivated_by = [ref.requirement("independent_check")]
    governs = [ref.component("proof"), ref.component("timing")]
}

ael.Operation(ref.component("proof"), "check") {
    title = "核对指定推导"
    statement = "逐步核对规则与已知前提，追溯目标实际依赖。"
    satisfies = [ref.requirement("independent_check")]
    post = ["给出已有条件与假设，不断言这些假设在现实中成立。"]
}
impl.Bind(ref.component("proof").operation("check")) {
    code = [impl.symbol("check", file = "src/proof.rs")]
    verified_by = [impl.symbol("missing_or_forged", file = "src/proof.rs"), impl.file("tests/grasp.rs")]
}

ael.Operation(ref.component("language"), "search") {
    title = "计算最小补充集合"
    statement = "预算不足时显式返回错误，避免误报没有可行方案。"
}
impl.Bind(ref.component("language").operation("search")) {
    code = [impl.symbol("Case::alternatives", file = "src/labels.rs")]
    verified_by = [impl.symbol("compare_to_exhaustive", file = "src/labels.rs")]
}

ael.Operation(ref.component("timing"), "ask") {
    title = "构造判别问题树"
    statement = "从题库中选择能区分候选的问题。当前存在无法完全区分时丢弃整棵树的限制。"
}
impl.Bind(ref.component("timing").operation("ask")) {
    code = [impl.symbol("ask", file = "src/handoff.rs")]
    verified_by = [impl.symbol("indistinguishable", file = "src/handoff.rs"), impl.file("tests/handoff.rs")]
}

ael.Operation(ref.component("timing"), "compare") {
    title = "比较两份判定"
    statement = "对比观测和判据，仅按改前毫秒数推断复用条件，不检验问题树是否存在。"
}
impl.Bind(ref.component("timing").operation("compare")) {
    code = [impl.symbol("Judgment::compare", file = "src/judgment.rs")]
    verified_by = [impl.symbol("reuse_depends_on_baseline_not_method_name", file = "src/judgment.rs")]
}

ael.Operation(ref.component("timing"), "follow") {
    title = "运行通过静态核对的计时推导"
    statement = "检查绑定与单位，生成预测表和问题树。"
    calls = [ref.component("timing").operation("ask")]
}
impl.Bind(ref.component("timing").operation("follow")) {
    code = [impl.symbol("follow", file = "src/binding.rs")]
    verified_by = [impl.file("tests/units.rs")]
}

ael.Operation(ref.component("playground"), "dispatch") {
    title = "分派浏览器请求"
    statement = "在 WASM 内调用 PX 搜索、核对、运行及判定。"
    calls = [ref.component("language").operation("search"), ref.component("proof").operation("check"), ref.component("timing").operation("follow")]
}
impl.Bind(ref.component("playground").operation("dispatch")) {
    code = [impl.symbol("dispatch", file = "src/web.rs")]
    verified_by = [impl.file("web/test.mjs")]
}
