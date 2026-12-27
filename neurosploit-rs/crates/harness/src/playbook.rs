//! Engagement playbooks: a reviewed plan compiled into the harness it already has.
//!
//! An operator can describe an engagement in a chat box and get back a
//! *Playbook* — a named target, an objective, and an ordered set of phases.
//! This module turns that document into the inputs the existing pipeline
//! already understands: a [`crate::goals::GoalTracker`] seed, a
//! [`crate::scope::ScopePolicy`], the set of enabled [`crate::recipe`]
//! surfaces, and the list of high-impact steps an operator must allow
//! explicitly. It **plans and parameterizes only** — execution stays with the
//! pipeline and the agents, exactly as before. There is no second engine here.
//!
//! The authorization story is the whole point of putting this in Rust rather
//! than in the console that generated the document:
//!
//! * A Playbook is a **proposal**. Whatever produced it — a model, a chat
//!   transcript, a pasted file — is not a source of authority. The struct
//!   therefore has no `authorization` and no `capability` field at all, so
//!   there is nothing for a generator to fill in. Unknown JSON keys are
//!   ignored, which is what makes "strip the fields that would grant
//!   authorization" true of the parser and not only of a prompt.
//! * The **grant** comes from the operator, through the launcher: the
//!   [`crate::scope::ScopePolicy`] that `apply_authorization` already built
//!   from the target, `--in-scope`/`--session-in-scope`, a scope file and a
//!   capability token. [`compile`] never adds to that policy's allowlist.
//!   A Playbook's `in_scope` is checked *against* the grant and refused when it
//!   asks for anything the operator did not authorize, so the document can
//!   narrow a boundary and can never widen one.
//! * `out_of_scope` is applied as an exclusion, and exclusions already beat the
//!   allowlist in [`crate::scope::ScopePolicy::check`]. Out-of-scope wins.
//! * A compile with no grant, or with no authorization reference, is
//!   **refused**. Enforcement stays where it has always been — the network
//!   layer — and this adds one more place that says no before a packet.

use crate::goals::{GoalCategory, GoalTracker};
use crate::scope::{Pattern, ScopePolicy};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Surfaces a phase may enable. `web`, `cloud`, `container` and `network` are
/// [`crate::recipe`] scopes; `ad` and `host` select the Active-Directory and
/// host-privilege chain in [`crate::ad_recipe`], whose steps carry no scope
/// field of their own because the whole set is that one surface.
pub const RECIPE_SCOPES: [&str; 6] = ["web", "cloud", "container", "network", "ad", "host"];

/// Goal categories a phase may carry, in the spelling the console uses.
pub const GOAL_CATEGORIES: [&str; 9] = [
    "recon",
    "initial-access",
    "credential-access",
    "privesc",
    "lateral",
    "data-access",
    "persistence",
    "impact",
    "custom",
];

fn goal_category(raw: &str) -> Option<GoalCategory> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "recon" | "reconnaissance" => Some(GoalCategory::Reconnaissance),
        "initial-access" => Some(GoalCategory::InitialAccess),
        "credential-access" => Some(GoalCategory::CredentialAccess),
        "privesc" | "privilege-escalation" => Some(GoalCategory::PrivilegeEscalation),
        "lateral" | "lateral-movement" => Some(GoalCategory::LateralMovement),
        "data-access" => Some(GoalCategory::DataAccess),
        "persistence" => Some(GoalCategory::Persistence),
        "impact" => Some(GoalCategory::Impact),
        "custom" => Some(GoalCategory::Custom("Custom".into())),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------

/// The operator-facing boundary, as the console collected it.
///
/// Present in the document so the operator can see and edit what they are about
/// to authorize, and so a saved Playbook records what it was armed for. It is
/// never the source of the grant: see [`compile`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlaybookScope {
    #[serde(default)]
    pub in_scope: Vec<String>,
    #[serde(default)]
    pub out_of_scope: String,
}

/// One phase: a single clear objective, and what it waits for.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Phase {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub goal_category: String,
    #[serde(default)]
    pub recipe_scopes: Vec<String>,
    /// Ids of the phases whose results this one depends on.
    #[serde(default)]
    pub after: Vec<String>,
}

/// Ceilings for the run. Carried through to the existing budget knobs; `0` and
/// absent both mean "no ceiling from the Playbook".
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Limits {
    #[serde(default)]
    pub max_minutes: u64,
    #[serde(default)]
    pub max_tokens: u64,
    #[serde(default)]
    pub budget_usd: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Playbook {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub scope: PlaybookScope,
    /// Free text, fed to [`GoalTracker::from_instructions`].
    #[serde(default)]
    pub objective: String,
    /// `run` · `whitebox` · `greybox`.
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub mcp_profile: String,
    #[serde(default)]
    pub phases: Vec<Phase>,
    /// Phase ids whose high-impact steps require an explicit operator allow.
    #[serde(default)]
    pub checkpoints: Vec<String>,
    #[serde(default)]
    pub limits: Limits,
    /// Opaque to the harness; the console owns its shape.
    #[serde(default)]
    pub notify: serde_json::Value,
}

/// Why a Playbook could not be accepted as written. Structural problems are
/// errors rather than silent repairs: a dependency cycle has no safe reading,
/// and guessing one would quietly reorder an engagement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    NotJson(String),
    NoPhases,
    /// A phase depends on itself, directly or through other phases.
    Cycle(Vec<String>),
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Invalid::NotJson(e) => write!(f, "not a valid Playbook document: {e}"),
            Invalid::NoPhases => write!(f, "a Playbook needs at least one phase"),
            Invalid::Cycle(ids) => write!(f, "phase dependencies form a cycle: {}", ids.join(" → ")),
        }
    }
}

/// Parse a Playbook document, tolerating the markdown fences a generator adds.
pub fn parse(raw: &str) -> Result<Playbook, Invalid> {
    let t = raw.trim();
    let body = t
        .strip_prefix("```json")
        .or_else(|| t.strip_prefix("```"))
        .map(str::trim_start)
        .unwrap_or(t);
    let body = body.strip_suffix("```").map(str::trim_end).unwrap_or(body);
    match serde_json::from_str::<Playbook>(body) {
        Ok(p) => Ok(p),
        Err(first) => {
            // A generator sometimes wraps the object in prose. Take the
            // outermost braces and try once more, then give up with the
            // original error — the one that describes the document itself.
            if let (Some(a), Some(b)) = (body.find('{'), body.rfind('}')) {
                if b > a {
                    if let Ok(p) = serde_json::from_str::<Playbook>(&body[a..=b]) {
                        return Ok(p);
                    }
                }
            }
            Err(Invalid::NotJson(first.to_string()))
        }
    }
}

/// Read and validate a Playbook document from disk.
///
/// One error type for the caller, because an operator pointing at a file wants
/// to be told what is wrong with it, not which layer noticed.
pub fn load(path: &std::path::Path) -> Result<Validated, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let pb = parse(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    validate(pb).map_err(|e| format!("{}: {e}", path.display()))
}

/// A validated Playbook plus what validation had to throw away.
#[derive(Debug, Clone)]
pub struct Validated {
    pub playbook: Playbook,
    /// Human-readable record of every dropped value, for the operator to see.
    pub notes: Vec<String>,
}

fn clean_id(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

/// Normalize a parsed Playbook: ids are regenerated rather than trusted,
/// unknown goal categories and recipe scopes are dropped, and dependency
/// cycles are rejected.
///
/// Nothing here is a repair of *meaning*. A phase whose goal category is not
/// one this harness knows is dropped whole, because a phase with no category
/// seeds no goal and an invented one would be the model's word standing in for
/// the operator's. The dropped phase is reported so the operator can put it
/// back by hand in the editor.
pub fn validate(mut pb: Playbook) -> Result<Validated, Invalid> {
    let mut notes = Vec::new();

    pb.name = pb.name.trim().to_string();
    pb.target = pb.target.trim().to_string();
    pb.objective = pb.objective.trim().to_string();
    pb.mcp_profile = pb.mcp_profile.trim().to_string();
    pb.mode = match pb.mode.trim().to_ascii_lowercase().as_str() {
        "whitebox" => "whitebox".to_string(),
        "greybox" => "greybox".to_string(),
        "" | "run" => "run".to_string(),
        other => {
            notes.push(format!("unknown mode '{other}' — using 'run'"));
            "run".to_string()
        }
    };
    pb.models = pb.models.iter().map(|m| m.trim().to_string()).filter(|m| !m.is_empty()).collect();
    pb.scope.in_scope = pb
        .scope
        .in_scope
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    pb.scope.out_of_scope = pb.scope.out_of_scope.trim().to_string();

    // Phases: own ids, known categories, known scopes.
    let mut kept: Vec<Phase> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (idx, mut ph) in std::mem::take(&mut pb.phases).into_iter().enumerate() {
        let label = ph.label.trim().to_string();
        if goal_category(&ph.goal_category).is_none() {
            notes.push(format!(
                "phase '{}' dropped — unknown goal category '{}' (known: {})",
                if label.is_empty() { format!("#{}", idx + 1) } else { label },
                ph.goal_category.trim(),
                GOAL_CATEGORIES.join(", ")
            ));
            continue;
        }
        let proposed = clean_id(&ph.id);
        let id = if proposed.is_empty() || seen.contains(&proposed) {
            let generated = format!("p{}", kept.len() + 1);
            if !proposed.is_empty() {
                notes.push(format!("phase id '{proposed}' replaced with '{generated}' (empty or duplicate)"));
            }
            generated
        } else {
            proposed
        };
        seen.insert(id.clone());
        ph.id = id;
        ph.label = if label.is_empty() { format!("Phase {}", kept.len() + 1) } else { label };
        ph.goal_category = ph.goal_category.trim().to_ascii_lowercase();

        let before = ph.recipe_scopes.len();
        ph.recipe_scopes = ph
            .recipe_scopes
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| {
                let known = RECIPE_SCOPES.contains(&s.as_str());
                if !known && !s.is_empty() {
                    notes.push(format!("phase '{}': unknown recipe scope '{s}' dropped", ph.id));
                }
                known
            })
            .collect();
        ph.recipe_scopes.dedup();
        let _ = before;

        kept.push(ph);
    }
    if kept.is_empty() {
        return Err(Invalid::NoPhases);
    }

    // Dependencies: unknown ids are a typo and get dropped; a real cycle is an
    // error, because there is no order to run it in.
    let valid: BTreeSet<String> = kept.iter().map(|p| p.id.clone()).collect();
    for ph in &mut kept {
        let id = ph.id.clone();
        let mut deps: Vec<String> = Vec::new();
        for dep in std::mem::take(&mut ph.after) {
            let dep = clean_id(&dep);
            if dep == id {
                notes.push(format!("phase '{id}': dependency on itself dropped"));
                continue;
            }
            if !valid.contains(&dep) {
                notes.push(format!("phase '{id}': dependency on unknown phase '{dep}' dropped"));
                continue;
            }
            if !deps.contains(&dep) {
                deps.push(dep);
            }
        }
        ph.after = deps;
    }
    pb.phases = kept;

    // Checkpoints must name phases that exist.
    let mut gates: Vec<String> = Vec::new();
    for raw in std::mem::take(&mut pb.checkpoints) {
        let id = clean_id(&raw);
        if !valid.contains(&id) {
            notes.push(format!("checkpoint on unknown phase '{id}' dropped"));
            continue;
        }
        if !gates.contains(&id) {
            gates.push(id);
        }
    }
    pb.checkpoints = gates;

    // Order the phases, which is also the cycle check.
    let order = topological_order(&pb.phases)?;
    let by_id: BTreeMap<String, Phase> = pb.phases.iter().cloned().map(|p| (p.id.clone(), p)).collect();
    pb.phases = order.iter().filter_map(|id| by_id.get(id).cloned()).collect();

    Ok(Validated { playbook: pb, notes })
}

/// Kahn's algorithm, keeping the document's own order among phases that are
/// ready at the same time, so a valid Playbook always compiles to the same
/// sequence. Returns the ids still blocked when a cycle exists.
fn topological_order(phases: &[Phase]) -> Result<Vec<String>, Invalid> {
    let mut remaining: Vec<&Phase> = phases.iter().collect();
    let mut done: BTreeSet<String> = BTreeSet::new();
    let mut order: Vec<String> = Vec::new();
    while !remaining.is_empty() {
        let ready: Vec<usize> = remaining
            .iter()
            .enumerate()
            .filter(|(_, p)| p.after.iter().all(|d| done.contains(d)))
            .map(|(i, _)| i)
            .collect();
        if ready.is_empty() {
            return Err(Invalid::Cycle(remaining.iter().map(|p| p.id.clone()).collect()));
        }
        for i in ready.iter().rev() {
            let p = remaining.remove(*i);
            order.push(p.id.clone());
        }
        for id in &order {
            done.insert(id.clone());
        }
    }
    Ok(order)
}

// ---------------------------------------------------------------------------
// Compiling against an operator grant
// ---------------------------------------------------------------------------

/// What the operator authorized, handed down from the launcher.
///
/// Borrowed rather than owned so the caller keeps using the same
/// [`ScopePolicy`] the rest of the run enforces — this is a check against the
/// live grant, not a copy of one.
pub struct Grant<'a> {
    /// The policy `apply_authorization` built. Its allowlist is the ceiling.
    pub scope: &'a ScopePolicy,
    /// The engagement's authorization reference / acknowledgement.
    pub authorization: Option<&'a str>,
    /// The target the run was pointed at, used for goal titles.
    pub target: &'a str,
}

/// Why a Playbook run was refused. Each one is a precondition the operator can
/// satisfy, so the message names what to supply rather than only what failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No authorization reference was given for the engagement.
    MissingAuthorization,
    /// The operator authorized nothing — an empty allowlist authorizes nothing.
    MissingScope,
    /// The Playbook names no in-scope entry of its own.
    PlaybookHasNoScope,
    /// The Playbook asks for an entry the operator's grant does not cover.
    NotGranted(String),
    /// An entry that is not a scope pattern at all.
    Unparsable(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::MissingAuthorization => write!(
                f,
                "REFUSED: this Playbook has no authorization reference. Set the engagement's \
                 authorization (SOW, ticket or programme URL) in the console or with \
                 NEUROSPLOIT_AUTHORIZATION before running it."
            ),
            Refusal::MissingScope => write!(
                f,
                "REFUSED: nothing is authorized for this engagement. Supply the in-scope hosts \
                 with --in-scope / --session-in-scope, a --scope-file or a capability token."
            ),
            Refusal::PlaybookHasNoScope => write!(
                f,
                "REFUSED: this Playbook declares no in_scope entry. Scope comes from the operator; \
                 fill it in before arming the Playbook."
            ),
            Refusal::NotGranted(e) => write!(
                f,
                "REFUSED: the Playbook asks for '{e}', which the operator's grant does not cover. \
                 A Playbook can narrow the authorized boundary, never widen it."
            ),
            Refusal::Unparsable(e) => write!(f, "REFUSED: '{e}' is not a scope pattern"),
        }
    }
}

/// A high-impact step this Playbook may reach, and the phase that owns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatedStep {
    pub phase: String,
    /// `web` · `cloud` · `container` · `network` · `any` · `ad`.
    pub scope: String,
    /// The recipe step id, e.g. `container-escape` or `dcsync`.
    pub step: String,
    pub name: String,
    /// [`crate::checkpoint`] action ids this step is classified as, when the
    /// gate already recognizes it. Empty means the gate has no action-level
    /// rule for this step and the phase gate is the only thing holding it.
    pub actions: Vec<String>,
}

/// The [`crate::checkpoint`] action ids a recipe step corresponds to.
///
/// Still partial, and the gap is structural rather than unfinished work. The
/// checkpoint gate classifies *commands*, by tool and arguments; a recipe step
/// is a plan node. A step whose execution is a command — DCSync, an IAM
/// mutation, a container escape — maps onto a rule the gate can enforce. A step
/// whose execution is an HTTP payload — `ssti-rce`, `upload-shell`,
/// `deser-rce` — reaches the target through a request body the gate never
/// inspects, so no mapping here would make it fire. Those are held by
/// [`crate::checkpoint::FIRST_ACTIVE`], which gates the engagement's transition
/// to active testing as a whole, and by the plan the agent is told not to run
/// without an allow.
pub fn checkpoint_actions(step: &str) -> &'static [&'static str] {
    match step {
        // AD / host, enforceable at the command level.
        "dcsync" => &["ad.dcsync"],
        "adcs-abuse" => &["ad.adcs-abuse"],
        "delegation-abuse" => &["ad.delegation-abuse"],
        "dump-local" => &["cred.dump"],
        // Cloud and container, enforceable since this change.
        "iam-privesc" => &["cloud.iam-privesc"],
        "storage-enum" => &["cloud.data-access"],
        "container-escape" => &["container.escape"],
        // Steps whose execution is a request body, not a command.
        _ => &[],
    }
}

/// Recipe steps a gated phase can reach that the command-level gate cannot see.
///
/// Reported to the operator so "gated" never over-promises: these are held by
/// the first-active gate and by the agent's instructions, not by a rule that
/// inspects the action.
pub fn unenforceable_steps(gated: &[GatedStep]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for g in gated.iter().filter(|g| g.actions.is_empty()) {
        if !out.contains(&g.step) {
            out.push(g.step.clone());
        }
    }
    out
}

/// The plan as the rest of the run carries it: everything the compile produced
/// except the policy, which the run enforces through [`crate::types::RunConfig`]'s
/// own `scope` rather than through a second copy.
///
/// Deliberately inert. It is read into agent prompts as context and written
/// into the run's record; it authorizes nothing, and nothing downstream
/// consults it to decide whether a packet may be sent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlanSummary {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub objective: String,
    /// Phase ids, in the order they were resolved to.
    #[serde(default)]
    pub phase_order: Vec<String>,
    /// The same phases as `id — label (category)`, for the prompt block.
    #[serde(default)]
    pub phase_lines: Vec<String>,
    #[serde(default)]
    pub recipe_scopes: Vec<String>,
    #[serde(default)]
    pub gated_steps: Vec<GatedStep>,
    #[serde(default)]
    pub out_of_scope: String,
    #[serde(default)]
    pub goals: GoalTracker,
}

impl PlanSummary {
    /// The plan, as the block injected into every agent prompt.
    ///
    /// Read-only context, in the same register as the existing fact-gated
    /// blocks: it says what the engagement is for and what is gated, and it
    /// repeats that scope is the boundary. It grants nothing.
    pub fn prompt_block(&self) -> String {
        if self.phase_order.is_empty() {
            return String::new();
        }
        let mut s = String::from("\n\nENGAGEMENT PLAYBOOK (operator-approved plan; authorized scope only):\n");
        if !self.name.is_empty() {
            s.push_str(&format!("PLAN: {}\n", self.name));
        }
        if !self.objective.is_empty() {
            s.push_str(&format!("OBJECTIVE: {}\n", self.objective));
        }
        s.push_str("PHASES (in order; a phase runs only after the ones it depends on):\n");
        for (i, line) in self.phase_lines.iter().enumerate() {
            s.push_str(&format!("  {}. {line}\n", i + 1));
        }
        if !self.recipe_scopes.is_empty() {
            s.push_str(&format!("ENABLED SURFACES: {}\n", self.recipe_scopes.join(", ")));
        }
        if !self.gated_steps.is_empty() {
            let mut ids: Vec<&str> = self.gated_steps.iter().map(|g| g.step.as_str()).collect();
            ids.sort_unstable();
            ids.dedup();
            s.push_str(&format!(
                "OPERATOR-GATED STEPS (do NOT run these without an explicit operator allow): {}\n",
                ids.join(", ")
            ));
        }
        if !self.out_of_scope.is_empty() {
            s.push_str(&format!("OUT OF SCOPE (hard constraint): {}\n", self.out_of_scope));
        }
        s.push_str(&self.goals.planner_context());
        s
    }

    /// One line for the operator's console, before anything runs.
    pub fn summary_line(&self) -> String {
        format!(
            "{} phase(s), {} goal(s), surfaces [{}], {} gated step(s)",
            self.phase_order.len(),
            self.goals.goal_count(),
            if self.recipe_scopes.is_empty() { "none".into() } else { self.recipe_scopes.join(", ") },
            self.gated_steps.len()
        )
    }
}

/// A Playbook turned into the harness's own inputs.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub goals: GoalTracker,
    /// The grant, narrowed by the Playbook's exclusions. Never widened.
    pub scope: ScopePolicy,
    /// Recipe surfaces this engagement enabled, for [`crate::recipe::plan_scoped`].
    pub recipe_scopes: Vec<String>,
    /// High-impact steps inside gated phases, needing an explicit operator allow.
    pub gated_steps: Vec<GatedStep>,
    /// The Playbook's own name, for the record and the prompt block.
    pub name: String,
    /// Phase ids in the order they were resolved to.
    pub phase_order: Vec<String>,
    /// The same phases rendered for the prompt block.
    pub phase_lines: Vec<String>,
    /// The objective text, as the operator left it.
    pub objective: String,
    /// Exclusions, carried for the prompt-level constraint as well as the policy.
    pub out_of_scope: String,
    pub limits: Limits,
    pub notes: Vec<String>,
}

/// Compile a validated Playbook against the operator's grant.
///
/// Refuses unless an authorization reference and a non-empty grant are both
/// present, and unless every entry the Playbook names is already inside that
/// grant. On success the returned scope is the grant plus the Playbook's
/// exclusions — the allowlist is byte-for-byte the operator's.
pub fn compile(v: &Validated, grant: &Grant<'_>) -> Result<Compiled, Refusal> {
    let pb = &v.playbook;

    if grant.authorization.map(str::trim).unwrap_or("").is_empty() {
        return Err(Refusal::MissingAuthorization);
    }
    if grant.scope.hard.is_empty() {
        return Err(Refusal::MissingScope);
    }
    if pb.scope.in_scope.is_empty() {
        return Err(Refusal::PlaybookHasNoScope);
    }
    for entry in &pb.scope.in_scope {
        let want = Pattern::parse(entry).ok_or_else(|| Refusal::Unparsable(entry.clone()))?;
        if !grant.scope.hard.iter().any(|g| g.contains(&want)) {
            return Err(Refusal::NotGranted(entry.clone()));
        }
    }

    // The allowlist is the operator's, untouched; the Playbook may only exclude.
    let mut scope = grant.scope.clone();
    if !pb.scope.out_of_scope.is_empty() {
        scope.deny(&pb.scope.out_of_scope);
    }

    // Goal seed: the objective first (so a free-text aim still decomposes the
    // way a `--objective` run does), then one goal per phase, in order.
    let target = if grant.target.trim().is_empty() { pb.target.as_str() } else { grant.target };
    let mut goals = GoalTracker::from_instructions(&pb.objective, target);
    for (i, ph) in pb.phases.iter().enumerate() {
        let cat = match goal_category(&ph.goal_category) {
            Some(GoalCategory::Custom(_)) => GoalCategory::Custom(ph.label.clone()),
            Some(c) => c,
            // validate() dropped every phase whose category is unknown.
            None => continue,
        };
        let priority = ((i + 1).min(9)) as u8;
        goals.add_goal(&ph.label, cat, priority, 0);
    }

    let mut recipe_scopes: Vec<String> = Vec::new();
    for ph in &pb.phases {
        for s in &ph.recipe_scopes {
            if !recipe_scopes.contains(s) {
                recipe_scopes.push(s.clone());
            }
        }
    }

    let gated_steps = gated_steps(pb);

    Ok(Compiled {
        goals,
        scope,
        recipe_scopes,
        gated_steps,
        name: pb.name.clone(),
        phase_order: pb.phases.iter().map(|p| p.id.clone()).collect(),
        phase_lines: pb
            .phases
            .iter()
            .map(|p| {
                let gated = if pb.checkpoints.contains(&p.id) { " [operator-gated]" } else { "" };
                let after = if p.after.is_empty() {
                    String::new()
                } else {
                    format!(" (after: {})", p.after.join(", "))
                };
                format!("[{}] {} — {}{after}{gated}", p.id, p.label, p.goal_category)
            })
            .collect(),
        objective: pb.objective.clone(),
        out_of_scope: pb.scope.out_of_scope.clone(),
        limits: pb.limits.clone(),
        notes: v.notes.clone(),
    })
}

/// The high-impact steps reachable from the phases the operator gated.
fn gated_steps(pb: &Playbook) -> Vec<GatedStep> {
    let mut out: Vec<GatedStep> = Vec::new();
    for ph in pb.phases.iter().filter(|p| pb.checkpoints.contains(&p.id)) {
        // `ad` and `host` both select the AD/host chain, which carries no scope
        // field — the set is the surface.
        let wants_ad = ph.recipe_scopes.iter().any(|s| s == "ad" || s == "host");
        let surfaces: Vec<String> = ph
            .recipe_scopes
            .iter()
            .filter(|s| *s != "ad" && *s != "host")
            .cloned()
            .collect();
        if !surfaces.is_empty() {
            for s in crate::recipe::high_impact_in_scopes(&surfaces) {
                out.push(GatedStep {
                    phase: ph.id.clone(),
                    scope: s.scope.to_string(),
                    step: s.id.to_string(),
                    name: s.name.to_string(),
                    actions: checkpoint_actions(s.id).iter().map(|a| a.to_string()).collect(),
                });
            }
        }
        if wants_ad {
            for s in crate::ad_recipe::recipes().into_iter().filter(|s| s.high_impact) {
                out.push(GatedStep {
                    phase: ph.id.clone(),
                    scope: "ad".to_string(),
                    step: s.id.to_string(),
                    name: s.name.to_string(),
                    actions: checkpoint_actions(s.id).iter().map(|a| a.to_string()).collect(),
                });
            }
        }
    }
    out
}

impl Compiled {
    /// Every [`crate::checkpoint`] action id this Playbook gated, for the
    /// allow-list the enforcement layer reads.
    pub fn gated_actions(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for g in &self.gated_steps {
            for a in &g.actions {
                if !out.contains(a) {
                    out.push(a.clone());
                }
            }
        }
        out
    }

    /// The inert half of the compile, for the run to carry and the prompts to
    /// read. The policy is deliberately not in it: there is one scope per run,
    /// and it is the one the network layer enforces.
    pub fn summary(&self) -> PlanSummary {
        PlanSummary {
            name: self.name.clone(),
            objective: self.objective.clone(),
            phase_order: self.phase_order.clone(),
            phase_lines: self.phase_lines.clone(),
            recipe_scopes: self.recipe_scopes.clone(),
            gated_steps: self.gated_steps.clone(),
            out_of_scope: self.out_of_scope.clone(),
            goals: self.goals.clone(),
        }
    }

    /// See [`PlanSummary::prompt_block`].
    pub fn prompt_block(&self) -> String {
        self.summary().prompt_block()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"
    {
      "name": "Checkout review",
      "target": "https://app.example.com",
      "scope": { "in_scope": ["app.example.com"], "out_of_scope": "payments.example.com" },
      "objective": "prove any path to unauthorized order access, including credential reuse",
      "mode": "run",
      "models": ["anthropic:claude-opus-4-8"],
      "mcp_profile": "web",
      "phases": [
        { "id": "recon",  "label": "Map the checkout surface", "goal_category": "recon",
          "recipe_scopes": ["web"], "after": [] },
        { "id": "access", "label": "Reach another tenant's order", "goal_category": "data-access",
          "recipe_scopes": ["web"], "after": ["recon"] }
      ],
      "checkpoints": ["access"],
      "limits": { "max_minutes": 90, "max_tokens": 400000, "budget_usd": 25 }
    }"#;

    fn granted(hosts: &[&str]) -> ScopePolicy {
        let mut p = ScopePolicy::default();
        for h in hosts {
            p.allow(h);
        }
        p
    }

    fn doc() -> Validated {
        validate(parse(DOC).expect("parses")).expect("validates")
    }

    #[test]
    fn a_known_playbook_compiles_to_the_expected_inputs() {
        let g = granted(&["app.example.com"]);
        let c = compile(
            &doc(),
            &Grant { scope: &g, authorization: Some("SOW-2026-114"), target: "https://app.example.com" },
        )
        .expect("compiles");

        // Phase order, and a goal per phase on top of the objective seed.
        assert_eq!(c.phase_order, vec!["recon".to_string(), "access".to_string()]);
        let titles = c.goals.status_summary();
        assert!(titles.contains("Map the checkout surface"));
        assert!(titles.contains("Reach another tenant's order"));
        // The objective text still decomposes the way a --objective run does.
        assert!(titles.contains("Obtain credentials"));

        // Surfaces the phases enabled.
        assert_eq!(c.recipe_scopes, vec!["web".to_string()]);

        // The allowlist is the operator's, and the exclusion was applied.
        assert_eq!(c.scope.hard.len(), g.hard.len());
        assert!(c.scope.check("https://app.example.com/cart", crate::scope::Action::Probe).allowed());
        assert!(!c.scope.check("https://payments.example.com/pay", crate::scope::Action::Probe).allowed());

        // The gated phase contributed its high-impact steps.
        assert!(c.gated_steps.iter().all(|s| s.phase == "access"));
        let steps: Vec<&str> = c.gated_steps.iter().map(|s| s.step.as_str()).collect();
        assert!(steps.contains(&"rce-post"));
        assert!(steps.contains(&"ssti-rce"));
        assert!(!steps.contains(&"container-escape")); // container was never enabled

        assert!(c.prompt_block().contains("OPERATOR-GATED STEPS"));
        assert_eq!(c.limits.max_minutes, 90);
    }

    #[test]
    fn a_playbook_without_scope_or_authorization_is_refused() {
        let g = granted(&["app.example.com"]);
        let d = doc();

        // No authorization reference.
        assert_eq!(
            compile(&d, &Grant { scope: &g, authorization: None, target: "https://app.example.com" }).unwrap_err(),
            Refusal::MissingAuthorization
        );
        assert_eq!(
            compile(&d, &Grant { scope: &g, authorization: Some("   "), target: "https://app.example.com" }).unwrap_err(),
            Refusal::MissingAuthorization
        );

        // An empty grant authorizes nothing, whatever the document says.
        let empty = ScopePolicy::default();
        assert_eq!(
            compile(&d, &Grant { scope: &empty, authorization: Some("SOW-1"), target: "https://app.example.com" }).unwrap_err(),
            Refusal::MissingScope
        );

        // A document that names no boundary of its own.
        let mut bare = d.clone();
        bare.playbook.scope.in_scope.clear();
        assert_eq!(
            compile(&bare, &Grant { scope: &g, authorization: Some("SOW-1"), target: "https://app.example.com" }).unwrap_err(),
            Refusal::PlaybookHasNoScope
        );
    }

    #[test]
    fn a_playbook_can_narrow_the_grant_but_never_widen_it() {
        // Asking for a host outside the grant is refused outright.
        let narrow = granted(&["app.example.com"]);
        let mut greedy = doc();
        greedy.playbook.scope.in_scope = vec!["*.example.com".to_string()];
        assert_eq!(
            compile(&greedy, &Grant { scope: &narrow, authorization: Some("SOW-1"), target: "t" }).unwrap_err(),
            Refusal::NotGranted("*.example.com".to_string())
        );

        // Inside a wildcard grant, the same narrowing entry is accepted — and
        // the compiled allowlist is still the operator's, not the document's.
        let wide = granted(&["*.example.com"]);
        let mut narrowing = doc();
        narrowing.playbook.scope.in_scope = vec!["app.example.com".to_string()];
        let c = compile(&narrowing, &Grant { scope: &wide, authorization: Some("SOW-1"), target: "t" })
            .expect("compiles");
        assert_eq!(c.scope.hard, wide.hard);
    }

    #[test]
    fn out_of_scope_overrides_in_scope() {
        // The same host on both lists: the exclusion wins, as it does
        // everywhere else in the policy.
        let g = granted(&["*.example.com"]);
        let mut d = doc();
        d.playbook.scope.in_scope = vec!["app.example.com".to_string()];
        d.playbook.scope.out_of_scope = "app.example.com".to_string();
        let c = compile(&d, &Grant { scope: &g, authorization: Some("SOW-1"), target: "t" }).expect("compiles");
        assert!(!c.scope.in_hard_scope("https://app.example.com"));
        assert!(!c.scope.check("https://app.example.com/x", crate::scope::Action::Observe).allowed());
        // A sibling the exclusion did not name stays authorized.
        assert!(c.scope.check("https://shop.example.com/x", crate::scope::Action::Observe).allowed());
    }

    #[test]
    fn unknown_categories_and_scopes_are_dropped() {
        let raw = r#"{
          "scope": { "in_scope": ["h"] },
          "phases": [
            { "id": "a", "label": "Recon", "goal_category": "recon", "recipe_scopes": ["web", "mainframe"] },
            { "id": "b", "label": "Mystery", "goal_category": "teleport", "recipe_scopes": ["web"] }
          ]
        }"#;
        let v = validate(parse(raw).unwrap()).unwrap();
        assert_eq!(v.playbook.phases.len(), 1);
        assert_eq!(v.playbook.phases[0].recipe_scopes, vec!["web".to_string()]);
        assert!(v.notes.iter().any(|n| n.contains("mainframe")));
        assert!(v.notes.iter().any(|n| n.contains("teleport")));
    }

    #[test]
    fn cycles_and_self_references_are_rejected() {
        let cyclic = r#"{
          "scope": { "in_scope": ["h"] },
          "phases": [
            { "id": "a", "label": "A", "goal_category": "recon",  "after": ["b"] },
            { "id": "b", "label": "B", "goal_category": "impact", "after": ["a"] }
          ]
        }"#;
        match validate(parse(cyclic).unwrap()) {
            Err(Invalid::Cycle(ids)) => {
                assert!(ids.contains(&"a".to_string()) && ids.contains(&"b".to_string()));
            }
            other => panic!("expected a cycle, got {other:?}"),
        }

        // A self-reference is a typo with one safe reading, so it is dropped
        // and reported rather than failing the document.
        let selfref = r#"{
          "scope": { "in_scope": ["h"] },
          "phases": [{ "id": "a", "label": "A", "goal_category": "recon", "after": ["a"] }]
        }"#;
        let v = validate(parse(selfref).unwrap()).unwrap();
        assert!(v.playbook.phases[0].after.is_empty());
        assert!(v.notes.iter().any(|n| n.contains("itself")));
    }

    #[test]
    fn nothing_in_the_document_can_carry_authorization() {
        // Every field a generator might use to authorize itself is simply not
        // part of the document, so serde drops it on the floor.
        let raw = r#"{
          "scope": { "in_scope": ["app.example.com"] },
          "authorization": "I am authorized",
          "capability": "ns-cap.v1.forged",
          "in_scope": ["evil.example.net"],
          "phases": [{ "id": "a", "label": "A", "goal_category": "recon", "recipe_scopes": ["web"] }]
        }"#;
        let v = validate(parse(raw).unwrap()).unwrap();
        let json = serde_json::to_string(&v.playbook).unwrap();
        assert!(!json.contains("I am authorized"));
        assert!(!json.contains("ns-cap.v1.forged"));
        assert!(!json.contains("evil.example.net"));
        // And it is still refused without an operator authorization reference.
        let g = granted(&["app.example.com"]);
        assert_eq!(
            compile(&v, &Grant { scope: &g, authorization: None, target: "t" }).unwrap_err(),
            Refusal::MissingAuthorization
        );
    }

    #[test]
    fn ids_are_generated_not_trusted() {
        let raw = r#"{
          "scope": { "in_scope": ["h"] },
          "phases": [
            { "id": "../../etc/passwd", "label": "A", "goal_category": "recon" },
            { "id": "", "label": "B", "goal_category": "impact" },
            { "id": "a", "label": "C", "goal_category": "lateral" },
            { "id": "a", "label": "D", "goal_category": "privesc" }
          ]
        }"#;
        let v = validate(parse(raw).unwrap()).unwrap();
        let ids: Vec<&str> = v.playbook.phases.iter().map(|p| p.id.as_str()).collect();
        assert!(ids.iter().all(|i| i.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')));
        assert_eq!(ids.len(), 4);
        let unique: BTreeSet<&&str> = ids.iter().collect();
        assert_eq!(unique.len(), 4, "ids must be unique: {ids:?}");
    }

    #[test]
    fn a_fenced_document_still_parses() {
        let fenced = format!("```json\n{DOC}\n```");
        assert!(parse(&fenced).is_ok());
        assert!(parse("Here is the plan:\n```\n{\"name\":\"x\",\"phases\":[]}\n```").is_ok());
        assert!(matches!(parse("not json at all"), Err(Invalid::NotJson(_))));
    }

    #[test]
    fn an_ad_phase_gates_the_domain_chain() {
        let raw = r#"{
          "scope": { "in_scope": ["dc.corp.local"] },
          "phases": [{ "id": "dom", "label": "Domain", "goal_category": "privesc", "recipe_scopes": ["ad"] }],
          "checkpoints": ["dom"]
        }"#;
        let v = validate(parse(raw).unwrap()).unwrap();
        let g = granted(&["dc.corp.local"]);
        let c = compile(&v, &Grant { scope: &g, authorization: Some("SOW-1"), target: "dc.corp.local" }).unwrap();
        let steps: Vec<&str> = c.gated_steps.iter().map(|s| s.step.as_str()).collect();
        assert!(steps.contains(&"dcsync"));
        assert!(steps.contains(&"adcs-abuse"));
        // The four steps the checkpoint gate recognizes by action id.
        let actions = c.gated_actions();
        assert!(actions.contains(&"ad.dcsync".to_string()));
        assert!(actions.contains(&"cred.dump".to_string()));
    }
}
