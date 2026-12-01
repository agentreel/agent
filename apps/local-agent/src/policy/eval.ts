import { matchRuleNormalized } from "../guard/matcher.js";
import {
  isCommandAllowedByList,
  legacyOnlyCommandAllowEntries,
} from "./command-allow.js";
import { RULES } from "../guard/rules.js";
import type { MatchContext, Rule, Severity } from "../guard/types.js";
import {
  capRegexInput,
  compileSafeRegex,
  REGEX_INPUT_CAP,
  runWithTimeout,
  testSafeRegex,
} from "./regex.js";
import {
  isNoOrgPolicy,
  resolveEffectiveRuleApproval,
  type CustomRule,
  type CustomRuleCondition,
  type CustomRuleScope,
  type Policy,
  type PolicyAction,
  type PolicyDecisionAction,
  type PolicyTool,
  type RuleApprovalConfig,
} from "./types.js";

export const POLICY_EVAL_DEADLINE_MS = 50;
export const EVAL_TIMEOUT_REASON = "eval_timeout";
export const INVALID_RULE_REASON = "invalid_rule";
export const INPUT_TOO_LONG_REASON = "input_too_long";
export { REGEX_INPUT_CAP };

export interface PolicyEvalInput {
  tool: PolicyTool;
  toolName: string;
  command?: string;
  file_path?: string;
  url?: string;
  mcp_tool?: string;
  toolInput?: unknown;
  repo?: string;
  branch?: string;
  member?: string;
  /** Contents of SQL script files the command runs (psql -f, mysql <). */
  referencedSqlContent?: string;
}

export interface PolicyRuleMatch {
  /**
   * Set when this is a fail-closed entry for an enforcing regex rule that
   * could not be checked because the input exceeded REGEX_INPUT_CAP and the
   * capped prefix did not match.
   */
  input_too_long?: boolean;
  rule_id: string;
  name: string;
  message: string;
  action: PolicyAction;
  severity: Severity;
  source: "builtin" | "custom";
  approval?: RuleApprovalConfig;
}

export interface PolicyEvalResult {
  action: PolicyDecisionAction;
  rule_ids: string[];
  matches: PolicyRuleMatch[];
  downgraded: boolean;
  original_action?: PolicyAction;
  timed_out?: boolean;
  invalid_rule?: boolean;
  invalid_rule_ids?: string[];
  reason?: string;
  unevaluated_enforcing?: boolean;
  input_too_long?: boolean;
  input_too_long_rule_ids?: string[];
  /**
   * Command allowlist entries that would have exempted this command under
   * the previous substring rule but do not under token-prefix matching.
   * TODO(#61): remove after one release.
   */
  legacy_allow_command_entries?: string[];
}

export interface PolicyEvalOptions {
  deadlineMs?: number;
  nowMs?: () => number;
}

const ACTION_RANK: Record<PolicyDecisionAction, number> = {
  allow: 0,
  flag: 1,
  require_approval: 2,
  block: 3,
};

interface GlobToken {
  kind: "char" | "any_char" | "star" | "globstar" | "globstar_slash";
  char?: string;
}

function tokenizeGlob(pattern: string, pathAware: boolean): GlobToken[] {
  const tokens: GlobToken[] = [];
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === "*") {
      let stars = 0;
      while (i < pattern.length && pattern[i] === "*") {
        stars++;
        i++;
      }
      if (pathAware && stars >= 2) {
        if (pattern[i] === "/") {
          tokens.push({ kind: "globstar_slash" });
          i++;
        } else {
          tokens.push({ kind: "globstar" });
        }
      } else if (pathAware) {
        tokens.push({ kind: "star" });
      } else {
        tokens.push({ kind: "globstar" });
      }
    } else if (ch === "?") {
      tokens.push({ kind: "any_char" });
      i++;
    } else {
      tokens.push({ kind: "char", char: ch });
      i++;
    }
  }
  return tokens;
}

/**
 * Linear-time glob matcher (no regex backtracking).
 * When pathAware is true: "*" matches non-"/" chars, "**" matches any chars,
 * "**\/" matches zero or more path segments, and "?" matches one non-"/" char.
 * When pathAware is false: "*" and "**" match any chars and "?" matches one char.
 */
export function matchGlob(
  text: string,
  pattern: string,
  caseSensitive: boolean = true,
  pathAware: boolean = true,
): boolean {
  const s = caseSensitive ? text : text.toLowerCase();
  const p = caseSensitive ? pattern : pattern.toLowerCase();
  const tokens = tokenizeGlob(p, pathAware);

  const m = tokens.length;
  const n = s.length;

  let prev = new Uint8Array(n + 1);
  prev[0] = 1;

  for (let ti = 0; ti < m; ti++) {
    const tok = tokens[ti]!;
    const curr = new Uint8Array(n + 1);

    if (tok.kind === "globstar") {
      let matched = false;
      for (let j = 0; j <= n; j++) {
        if (prev[j]) matched = true;
        if (matched) curr[j] = 1;
      }
    } else if (tok.kind === "globstar_slash") {
      let seenPrefix = false;
      for (let j = 0; j <= n; j++) {
        if (prev[j]) {
          curr[j] = 1;
          seenPrefix = true;
        }
        if (seenPrefix && j > 0 && s[j - 1] === "/") {
          curr[j] = 1;
        }
      }
    } else if (tok.kind === "star") {
      let matched = false;
      for (let j = 0; j <= n; j++) {
        if (j > 0 && s[j - 1] === "/") {
          matched = false;
        }
        if (prev[j]) matched = true;
        if (matched) curr[j] = 1;
      }
    } else if (tok.kind === "any_char") {
      for (let j = 1; j <= n; j++) {
        if (prev[j - 1] && (!pathAware || s[j - 1] !== "/")) {
          curr[j] = 1;
        }
      }
    } else {
      for (let j = 1; j <= n; j++) {
        if (prev[j - 1] && s[j - 1] === tok.char) {
          curr[j] = 1;
        }
      }
    }

    prev = curr;
  }

  return prev[n] === 1;
}

function hasGlobChars(s: string): boolean {
  return s.includes("*") || s.includes("?");
}

function isRepoAllowed(repo: string | undefined, allowedRepos: string[]): boolean {
  if (!repo || allowedRepos.length === 0) return false;
  for (const allowed of allowedRepos) {
    if (!allowed) continue;
    if (hasGlobChars(allowed)) {
      if (matchGlob(repo, allowed, true, true)) return true;
    } else if (repo === allowed) {
      return true;
    }
  }
  return false;
}

const matchCommandGlob = (text: string, pattern: string): boolean =>
  matchGlob(text, pattern, true, false);

/**
 * Plain entries match by shell words from the start of each segment, globs
 * match each segment, and every segment must be allowed. See
 * ./command-allow.ts for the tokenization and fail-closed rules.
 */
function isCommandAllowed(
  command: string | undefined,
  allowedCommands: string[],
): boolean {
  return isCommandAllowedByList(command, allowedCommands, matchCommandGlob);
}

function isPathAllowed(
  filePath: string | undefined,
  allowedPaths: string[],
): boolean {
  if (!filePath || allowedPaths.length === 0) return false;
  for (const allowed of allowedPaths) {
    if (!allowed) continue;
    if (hasGlobChars(allowed)) {
      if (matchGlob(filePath, allowed, true, true)) return true;
    } else if (allowed.endsWith("/")) {
      if (filePath.startsWith(allowed)) return true;
    } else if (filePath === allowed || filePath.startsWith(`${allowed}/`)) {
      return true;
    }
  }
  return false;
}

function isExemptByAllowLists(input: PolicyEvalInput, policy: Policy): boolean {
  if (isRepoAllowed(input.repo, policy.allow.repos)) return true;
  if (isCommandAllowed(input.command, policy.allow.commands)) return true;
  if (isPathAllowed(input.file_path, policy.allow.paths)) return true;
  return false;
}

function matchesScope(
  scope: CustomRuleScope | undefined,
  input: PolicyEvalInput,
): boolean {
  if (!scope) return true;

  if (scope.repos && scope.repos.length > 0) {
    if (!input.repo) return false;
    if (!scope.repos.some((g) => matchGlob(input.repo!, g, true, true))) {
      return false;
    }
  }

  if (scope.branches && scope.branches.length > 0) {
    if (!input.branch) return false;
    if (!scope.branches.some((g) => matchGlob(input.branch!, g, true, true))) {
      return false;
    }
  }

  if (scope.members && scope.members.length > 0) {
    if (!input.member) return false;
    if (!scope.members.includes(input.member)) {
      return false;
    }
  }

  // scope.teams is display-only in the CLI; team filtering happens on the server.

  if (scope.tools && scope.tools.length > 0) {
    if (!scope.tools.includes(input.tool)) {
      return false;
    }
  }

  return true;
}

interface FieldCandidate {
  value: string;
  pathAware: boolean;
}

interface EvalClock {
  deadline: number;
  nowMs: () => number;
  timedOut: boolean;
}

function checkExpired(clock: EvalClock): boolean {
  if (clock.timedOut) return true;
  if (clock.nowMs() >= clock.deadline) {
    clock.timedOut = true;
    return true;
  }
  return false;
}

function extractFieldCandidates(
  field: CustomRuleCondition["field"],
  input: PolicyEvalInput,
): FieldCandidate[] {
  switch (field) {
    case "command":
      return input.command !== undefined
        ? [{ value: input.command, pathAware: false }]
        : [];
    case "file_path":
      return input.file_path !== undefined
        ? [{ value: input.file_path, pathAware: true }]
        : [];
    case "tool":
      return input.toolName !== undefined
        ? [{ value: input.toolName, pathAware: false }]
        : [];
    case "url":
      return input.url !== undefined
        ? [{ value: input.url, pathAware: false }]
        : [];
    case "mcp_tool":
      return input.mcp_tool !== undefined
        ? [{ value: input.mcp_tool, pathAware: false }]
        : [];
    case "any": {
      const candidates: FieldCandidate[] = [];
      if (input.command !== undefined) {
        candidates.push({ value: input.command, pathAware: false });
      }
      if (input.file_path !== undefined) {
        candidates.push({ value: input.file_path, pathAware: true });
      }
      if (input.toolName !== undefined) {
        candidates.push({ value: input.toolName, pathAware: false });
      }
      if (input.url !== undefined) {
        candidates.push({ value: input.url, pathAware: false });
      }
      if (input.mcp_tool !== undefined) {
        candidates.push({ value: input.mcp_tool, pathAware: false });
      }
      return candidates;
    }
  }
}

interface RuleEvalState {
  compileFailed: boolean;
  /** Set when a regex condition was only checked on a capped prefix and missed. */
  inputTooLong: boolean;
}

function matchConditionAgainstCandidate(
  cond: CustomRuleCondition,
  candidate: FieldCandidate,
  clock: EvalClock,
  state: RuleEvalState,
): boolean {
  if (checkExpired(clock)) return false;

  const caseSensitive = cond.case_sensitive === true;
  const hay = caseSensitive ? candidate.value : candidate.value.toLowerCase();
  const needle = caseSensitive ? cond.value : cond.value.toLowerCase();

  switch (cond.op) {
    case "contains":
      return hay.includes(needle);
    case "starts_with":
      return hay.startsWith(needle);
    case "equals":
      return hay === needle;
    case "glob":
      return matchGlob(
        candidate.value,
        cond.value,
        caseSensitive,
        candidate.pathAware,
      );
    case "regex": {
      const remainingBeforeCompile = clock.deadline - clock.nowMs();
      if (remainingBeforeCompile <= 0) {
        clock.timedOut = true;
        return false;
      }
      const re = compileSafeRegex(cond.value, {
        caseSensitive,
        timeoutMs: Math.max(1, Math.floor(remainingBeforeCompile)),
        onTimeout: () => {
          clock.timedOut = true;
        },
      });
      if (clock.timedOut) return false;
      if (!re) {
        state.compileFailed = true;
        return false;
      }
      if (checkExpired(clock)) return false;
      const remainingBeforeTest = clock.deadline - clock.nowMs();
      if (remainingBeforeTest <= 0) {
        clock.timedOut = true;
        return false;
      }
      const capped = capRegexInput(candidate.value);
      const matched = testSafeRegex(
        re,
        capped.text,
        Math.max(1, Math.floor(remainingBeforeTest)),
        () => {
          clock.timedOut = true;
        },
      );
      if (matched) return true;
      if (capped.truncated) state.inputTooLong = true;
      if (checkExpired(clock)) return false;
      return false;
    }
  }
}

function matchesCondition(
  cond: CustomRuleCondition,
  input: PolicyEvalInput,
  clock: EvalClock,
  state: RuleEvalState,
): boolean {
  if (checkExpired(clock)) return false;
  const candidates = extractFieldCandidates(cond.field, input);
  if (candidates.length === 0) return false;
  for (const c of candidates) {
    if (checkExpired(clock)) return false;
    if (matchConditionAgainstCandidate(cond, c, clock, state)) return true;
    if (clock.timedOut || state.compileFailed) return false;
  }
  return false;
}

function matchesCustomRule(
  rule: CustomRule,
  input: PolicyEvalInput,
  clock: EvalClock,
  state: RuleEvalState,
): boolean {
  if (checkExpired(clock)) return false;
  if (!rule.enabled) return false;
  if (!rule.when || rule.when.length === 0) return false;
  if (!matchesScope(rule.scope, input)) return false;
  // A regex condition that missed only on a capped prefix is unknown, not
  // false. Keep checking the other conditions: if any is definitely false the
  // rule cannot match; otherwise the rule is reported as inputTooLong.
  let unknown = false;
  for (const cond of rule.when) {
    const condState: RuleEvalState = { compileFailed: false, inputTooLong: false };
    const matched = matchesCondition(cond, input, clock, condState);
    if (condState.compileFailed) state.compileFailed = true;
    if (clock.timedOut || state.compileFailed) return false;
    if (matched) continue;
    if (condState.inputTooLong) {
      unknown = true;
      continue;
    }
    state.inputTooLong = false;
    return false;
  }
  if (unknown) {
    state.inputTooLong = true;
    return false;
  }
  return true;
}

function buildBuiltinMatchContext(input: PolicyEvalInput): MatchContext {
  const payload: Record<string, unknown> = {};
  if (input.toolName) payload.tool_name = input.toolName;
  if (input.command !== undefined) payload.command = input.command;
  if (input.file_path !== undefined) payload.file_path = input.file_path;
  if (input.url !== undefined) payload.url = input.url;
  if (input.mcp_tool !== undefined) payload.mcp_tool = input.mcp_tool;
  if (input.toolInput !== undefined) payload.tool_input = input.toolInput;
  if (input.referencedSqlContent !== undefined) {
    payload.referenced_sql = input.referencedSqlContent;
  }

  return {
    command: input.command,
    payload: Object.keys(payload).length > 0 ? payload : undefined,
    type: "tool_use_pre",
  };
}

function isEnforcingAction(action: PolicyAction): boolean {
  return action === "block" || action === "require_approval";
}

function hasRegexCondition(rule: CustomRule): boolean {
  return Array.isArray(rule.when) && rule.when.some((c) => c.op === "regex");
}

function orderCustomRules(customRules: CustomRule[]): CustomRule[] {
  const cheap: CustomRule[] = [];
  const regexEnforcing: CustomRule[] = [];
  const regexFlag: CustomRule[] = [];
  for (const rule of customRules) {
    if (!rule.enabled || !rule.when || rule.when.length === 0) continue;
    if (!hasRegexCondition(rule)) {
      cheap.push(rule);
    } else if (isEnforcingAction(rule.action)) {
      regexEnforcing.push(rule);
    } else {
      regexFlag.push(rule);
    }
  }
  return [...cheap, ...regexEnforcing, ...regexFlag];
}

function finalizeTimeout(
  matches: PolicyRuleMatch[],
  unevaluatedEnforcing: boolean,
  mode: Policy["mode"],
): PolicyEvalResult {
  let strictest: PolicyAction | null = null;
  for (const m of matches) {
    if (strictest === null || ACTION_RANK[m.action] > ACTION_RANK[strictest]) {
      strictest = m.action;
    }
  }

  let effective: PolicyAction;
  if (unevaluatedEnforcing) {
    effective = "block";
  } else if (strictest !== null && ACTION_RANK[strictest] > ACTION_RANK.flag) {
    effective = strictest;
  } else {
    effective = "flag";
  }

  const ruleIds = matches.map((m) => m.rule_id);

  if (mode === "observe" && isEnforcingAction(effective)) {
    return {
      action: "flag",
      rule_ids: ruleIds,
      matches,
      downgraded: true,
      original_action: effective,
      timed_out: true,
      reason: EVAL_TIMEOUT_REASON,
      unevaluated_enforcing: unevaluatedEnforcing,
    };
  }

  return {
    action: effective,
    rule_ids: ruleIds,
    matches,
    downgraded: false,
    timed_out: true,
    reason: EVAL_TIMEOUT_REASON,
    unevaluated_enforcing: unevaluatedEnforcing,
  };
}

function finalizeInvalidRule(
  matches: PolicyRuleMatch[],
  invalidRuleIds: string[],
  unevaluatedEnforcing: boolean,
  mode: Policy["mode"],
): PolicyEvalResult {
  let strictest: PolicyAction | null = null;
  for (const m of matches) {
    if (strictest === null || ACTION_RANK[m.action] > ACTION_RANK[strictest]) {
      strictest = m.action;
    }
  }

  let effective: PolicyAction;
  if (unevaluatedEnforcing) {
    effective = "block";
  } else if (strictest !== null && ACTION_RANK[strictest] > ACTION_RANK.flag) {
    effective = strictest;
  } else {
    effective = "flag";
  }

  const ruleIds = matches.map((m) => m.rule_id);

  if (mode === "observe" && isEnforcingAction(effective)) {
    return {
      action: "flag",
      rule_ids: ruleIds,
      matches,
      downgraded: true,
      original_action: effective,
      invalid_rule: true,
      invalid_rule_ids: invalidRuleIds,
      reason: INVALID_RULE_REASON,
      unevaluated_enforcing: unevaluatedEnforcing,
    };
  }

  return {
    action: effective,
    rule_ids: ruleIds,
    matches,
    downgraded: false,
    invalid_rule: true,
    invalid_rule_ids: invalidRuleIds,
    reason: INVALID_RULE_REASON,
    unevaluated_enforcing: unevaluatedEnforcing,
  };
}

/**
 * Pure, synchronous, network-free policy evaluator.
 * Evaluates built-in Guard rules first, then cheap custom rules, then regex
 * custom rules (block/require_approval before flag). On deadline expiry, keeps
 * collected matches, fails closed if any enforcing rule was unevaluated or
 * timed out, and otherwise returns the strictest result plus an eval_timeout flag.
 */
export function evaluatePolicy(
  input: PolicyEvalInput,
  policy: Policy,
  builtinRules: Rule[] = RULES,
  opts: PolicyEvalOptions = {},
): PolicyEvalResult {
  const nowMs = opts.nowMs ?? (() => performance.now());
  const deadlineMs = opts.deadlineMs ?? POLICY_EVAL_DEADLINE_MS;
  const clock: EvalClock = {
    deadline: nowMs() + deadlineMs,
    nowMs,
    timedOut: false,
  };

  if (isNoOrgPolicy(policy) || isExemptByAllowLists(input, policy)) {
    return {
      action: "allow",
      rule_ids: [],
      matches: [],
      downgraded: false,
    };
  }

  const result = evaluateRules(input, policy, builtinRules, clock);
  // TODO(#61): remove after one release (see legacyOnlyCommandAllowEntries).
  const legacy = legacyOnlyCommandAllowEntries(
    input.command,
    policy.allow.commands,
    matchCommandGlob,
  );
  if (legacy.length > 0) result.legacy_allow_command_entries = legacy;
  return result;
}

function evaluateRules(
  input: PolicyEvalInput,
  policy: Policy,
  builtinRules: Rule[],
  clock: EvalClock,
): PolicyEvalResult {

  const enabledBuiltins: Array<{
    rule: Rule;
    effectiveRule: Rule;
    action: PolicyAction;
    override: Policy["builtin"][string] | undefined;
  }> = [];
  for (const rule of builtinRules) {
    const override = policy.builtin[rule.id];
    const enabled = override !== undefined ? override.enabled : rule.enabled;
    if (!enabled) continue;
    enabledBuiltins.push({
      rule,
      effectiveRule: rule.enabled ? rule : { ...rule, enabled: true },
      action: override?.action ?? "flag",
      override,
    });
  }

  const orderedCustom = orderCustomRules(policy.custom);

  const hasEnforcingCustomFrom = (start: number): boolean => {
    for (let j = start; j < orderedCustom.length; j++) {
      if (isEnforcingAction(orderedCustom[j]!.action)) return true;
    }
    return false;
  };

  const hasEnforcingBuiltinFrom = (start: number): boolean => {
    for (let j = start; j < enabledBuiltins.length; j++) {
      if (isEnforcingAction(enabledBuiltins[j]!.action)) return true;
    }
    return false;
  };

  const matches: PolicyRuleMatch[] = [];
  const ctx = buildBuiltinMatchContext(input);

  // Built-in Guard rules use native RegExp objects outside the safe subset
  // (some are quadratic on long adversarial input), so the whole built-in
  // pass runs under the VM watchdog and is preempted at the deadline. On
  // preemption, builtinIndex is the rule that was running (unevaluated).
  let builtinIndex = 0;
  let builtinDeadlineHit = false;
  const runBuiltins = (): void => {
    for (; builtinIndex < enabledBuiltins.length; builtinIndex++) {
      if (checkExpired(clock)) {
        builtinDeadlineHit = true;
        return;
      }
      const entry = enabledBuiltins[builtinIndex]!;
      const finding = matchRuleNormalized(entry.effectiveRule, ctx);
      if (finding) {
        const severity: Severity = entry.override?.severity ?? finding.severity;
        const effectiveApproval =
          entry.action === "require_approval"
            ? resolveEffectiveRuleApproval(
                entry.override?.approval,
                policy.approval_defaults,
              )
            : entry.override?.approval;
        matches.push({
          rule_id: entry.rule.id,
          name: entry.rule.name,
          message: entry.rule.description || entry.rule.name,
          action: entry.action,
          severity,
          source: "builtin",
          ...(effectiveApproval ? { approval: effectiveApproval } : {}),
        });
      }
      const hasMoreRules =
        builtinIndex + 1 < enabledBuiltins.length || orderedCustom.length > 0;
      if (hasMoreRules && checkExpired(clock)) {
        builtinIndex++;
        builtinDeadlineHit = true;
        return;
      }
    }
  };

  if (enabledBuiltins.length > 0) {
    const remaining = clock.deadline - clock.nowMs();
    if (remaining <= 0) {
      clock.timedOut = true;
      builtinDeadlineHit = true;
    } else {
      const run = runWithTimeout(runBuiltins, remaining);
      if (!run.ok) {
        clock.timedOut = true;
        builtinDeadlineHit = true;
      }
    }
  }
  if (builtinDeadlineHit) {
    return finalizeTimeout(
      matches,
      hasEnforcingBuiltinFrom(builtinIndex) || hasEnforcingCustomFrom(0),
      policy.mode,
    );
  }

  const invalidRuleIds: string[] = [];
  let invalidEnforcing = false;
  // Fail-closed entries for enforcing regex rules that could not be checked
  // because the input exceeded REGEX_INPUT_CAP. Kept after real matches so a
  // real match is always the primary one at the same action rank.
  const tooLongMatches: PolicyRuleMatch[] = [];
  const allMatches = (): PolicyRuleMatch[] => [...matches, ...tooLongMatches];

  for (let i = 0; i < orderedCustom.length; i++) {
    if (checkExpired(clock)) {
      return finalizeTimeout(
        allMatches(),
        invalidEnforcing || hasEnforcingCustomFrom(i),
        policy.mode,
      );
    }
    const rule = orderedCustom[i]!;
    if (!matchesScope(rule.scope, input)) continue;
    const state: RuleEvalState = { compileFailed: false, inputTooLong: false };
    const matched = matchesCustomRule(rule, input, clock, state);
    if (matched) {
      const effectiveApproval =
        rule.action === "require_approval"
          ? resolveEffectiveRuleApproval(rule.approval, policy.approval_defaults)
          : rule.approval;
      matches.push({
        rule_id: rule.id,
        name: rule.name,
        message: rule.message || rule.name,
        action: rule.action,
        severity: rule.severity,
        source: "custom",
        ...(effectiveApproval ? { approval: effectiveApproval } : {}),
      });
      if (i + 1 < orderedCustom.length && checkExpired(clock)) {
        return finalizeTimeout(
          allMatches(),
          invalidEnforcing || hasEnforcingCustomFrom(i + 1),
          policy.mode,
        );
      }
    } else if (clock.timedOut) {
      return finalizeTimeout(
        allMatches(),
        invalidEnforcing || hasEnforcingCustomFrom(i),
        policy.mode,
      );
    } else if (state.compileFailed) {
      invalidRuleIds.push(rule.id);
      if (isEnforcingAction(rule.action)) {
        invalidEnforcing = true;
      }
    } else if (state.inputTooLong && isEnforcingAction(rule.action)) {
      // Over the cap: a block rule fails closed to block and a
      // require_approval rule to require_approval. Flag rules are skipped.
      const effectiveApproval =
        rule.action === "require_approval"
          ? resolveEffectiveRuleApproval(rule.approval, policy.approval_defaults)
          : rule.approval;
      tooLongMatches.push({
        input_too_long: true,
        rule_id: rule.id,
        name: rule.name,
        message: rule.message || rule.name,
        action: rule.action,
        severity: rule.severity,
        source: "custom",
        ...(effectiveApproval ? { approval: effectiveApproval } : {}),
      });
    }
  }

  const finalMatches = allMatches();
  const tooLongExtras = tooLongInfo(finalMatches);

  if (invalidRuleIds.length > 0) {
    return {
      ...finalizeInvalidRule(
        finalMatches,
        invalidRuleIds,
        invalidEnforcing,
        policy.mode,
      ),
      ...tooLongExtras,
    };
  }

  if (finalMatches.length === 0) {
    return {
      action: "allow",
      rule_ids: [],
      matches: [],
      downgraded: false,
    };
  }

  let strictest: PolicyAction = finalMatches[0]!.action;
  for (let i = 1; i < finalMatches.length; i++) {
    const candidate = finalMatches[i]!.action;
    if (ACTION_RANK[candidate] > ACTION_RANK[strictest]) {
      strictest = candidate;
    }
  }

  const ruleIds = finalMatches.map((m) => m.rule_id);
  // The reason is input_too_long only when the strictest action comes solely
  // from over-cap fail-closed entries, not from a real match.
  const reasonExtra =
    tooLongExtras.input_too_long &&
    !finalMatches.some((m) => !m.input_too_long && m.action === strictest)
      ? { reason: INPUT_TOO_LONG_REASON }
      : {};

  if (
    policy.mode === "observe" &&
    (strictest === "block" || strictest === "require_approval")
  ) {
    return {
      action: "flag",
      rule_ids: ruleIds,
      matches: finalMatches,
      downgraded: true,
      original_action: strictest,
      ...reasonExtra,
      ...tooLongExtras,
    };
  }

  return {
    action: strictest,
    rule_ids: ruleIds,
    matches: finalMatches,
    downgraded: false,
    ...reasonExtra,
    ...tooLongExtras,
  };
}

function tooLongInfo(
  matches: PolicyRuleMatch[],
): { input_too_long?: true; input_too_long_rule_ids?: string[] } {
  const ids = matches.filter((m) => m.input_too_long).map((m) => m.rule_id);
  return ids.length > 0
    ? { input_too_long: true, input_too_long_rule_ids: ids }
    : {};
}
