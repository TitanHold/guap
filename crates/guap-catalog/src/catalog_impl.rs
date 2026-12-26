use super::*;

impl SuiteCatalog {
    pub fn discover(config: CatalogConfig) -> Self {
        match config.mode {
            CatalogMode::Offline => Self::build_offline(config),
            CatalogMode::Live => Self::build_live(config),
        }
    }

    pub fn config(&self) -> &CatalogConfig {
        &self.config
    }

    pub fn is_offline(&self) -> bool {
        self.config.mode == CatalogMode::Offline
    }

    pub fn suites(&self) -> &[DiscoveredSuite] {
        &self.suites
    }

    pub fn tools(&self) -> &[IndexedTool] {
        &self.tools
    }

    /// Returns all indexed tools permitted under the requested [`TargetProfile`].
    pub fn tools_for_profile(&self, profile: TargetProfile) -> Vec<&IndexedTool> {
        self.tools
            .iter()
            .filter(|tool| tool.target_metadata.is_available_in(profile))
            .collect()
    }

    pub fn total_readonly_tools(&self) -> usize {
        self.tools.iter().filter(|t| t.read_only).count()
    }

    pub fn total_mutating_tools(&self) -> usize {
        self.tools.iter().filter(|t| !t.read_only).count()
    }

    pub fn ready_suite_count(&self) -> usize {
        self.suites
            .iter()
            .filter(|s| {
                matches!(
                    s.availability,
                    SuiteAvailability::Ready | SuiteAvailability::SyntheticOffline
                )
            })
            .count()
    }

    pub fn get_suite(&self, suite_id: &str) -> Option<&DiscoveredSuite> {
        self.suites
            .iter()
            .find(|s| s.suite_id.eq_ignore_ascii_case(suite_id) || s.portal.eq_ignore_ascii_case(suite_id))
    }

    /// Resolve either `<suite>/<tool>` or an unambiguous `<tool>` name.
    pub fn resolve_tool(&self, tool_ref: &str) -> Result<&IndexedTool, CatalogError> {
        let trimmed = tool_ref.trim();
        if let Some((suite_part, tool_part)) = trimmed.split_once('/') {
            let key = format!("{}/{}", suite_part.to_ascii_lowercase(), tool_part);
            if let Some(&idx) = self.by_qualified.get(&key) {
                return Ok(&self.tools[idx]);
            }
            // Case-insensitive fallback
            if let Some(found) = self.tools.iter().find(|t| {
                (t.suite_id.eq_ignore_ascii_case(suite_part) || t.portal.eq_ignore_ascii_case(suite_part))
                    && t.tool_name.eq_ignore_ascii_case(tool_part)
            }) {
                return Ok(found);
            }
            return Err(CatalogError::ToolNotFound(trimmed.to_string()));
        }

        if let Some(indices) = self.by_bare_name.get(trimmed) {
            if indices.len() == 1 {
                return Ok(&self.tools[indices[0]]);
            }
            let suites: Vec<String> = indices
                .iter()
                .map(|&i| format!("{}/{}", self.tools[i].suite_id, self.tools[i].tool_name))
                .collect();
            return Err(CatalogError::AmbiguousTool(trimmed.to_string(), suites.join(", ")));
        }

        // Case-insensitive bare match
        let matches: Vec<&IndexedTool> = self
            .tools
            .iter()
            .filter(|t| t.tool_name.eq_ignore_ascii_case(trimmed))
            .collect();
        match matches.len() {
            0 => Err(CatalogError::ToolNotFound(trimmed.to_string())),
            1 => Ok(matches[0]),
            _ => {
                let suites: Vec<String> = matches.iter().map(|t| t.qualified_id.clone()).collect();
                Err(CatalogError::AmbiguousTool(trimmed.to_string(), suites.join(", ")))
            }
        }
    }

    /// Ranked lazy schema search capped at `1..=10` tools so agents never blow prompt context.
    pub fn search_tools(
        &self,
        query: &str,
        domain_filter: Option<&str>,
        suite_filter: Option<&str>,
        read_only_only: bool,
        max_results: usize,
    ) -> Vec<&IndexedTool> {
        self.search_tools_for_profile(query, domain_filter, suite_filter, read_only_only, None, max_results)
    }

    /// Ranked lazy schema search optionally filtered to tools available in `profile`.
    pub fn search_tools_for_profile(
        &self,
        query: &str,
        domain_filter: Option<&str>,
        suite_filter: Option<&str>,
        read_only_only: bool,
        profile: Option<TargetProfile>,
        max_results: usize,
    ) -> Vec<&IndexedTool> {
        let cap = max_results.clamp(1, 10);
        let q_lower = query.trim().to_ascii_lowercase();
        let tokens: Vec<&str> = q_lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '-')
            .filter(|t| !t.is_empty())
            .collect();

        let mut scored: Vec<(i64, usize)> = Vec::new();
        for (idx, tool) in self.tools.iter().enumerate() {
            if read_only_only && !tool.read_only {
                continue;
            }
            if let Some(prof) = profile
                && !tool.target_metadata.is_available_in(prof)
            {
                continue;
            }
            if let Some(dom) = domain_filter
                && !dom.trim().is_empty()
                && !tool.domain.eq_ignore_ascii_case(dom.trim())
            {
                continue;
            }
            if let Some(sf) = suite_filter
                && !sf.trim().is_empty()
                && !tool.suite_id.eq_ignore_ascii_case(sf.trim())
                && !tool.portal.eq_ignore_ascii_case(sf.trim())
            {
                continue;
            }

            if tokens.is_empty() {
                scored.push((1, idx));
                continue;
            }

            let name_l = tool.tool_name.to_ascii_lowercase();
            let qual_l = tool.qualified_id.to_ascii_lowercase();
            let desc_l = tool.description.to_ascii_lowercase();
            let suite_l = tool.suite_id.to_ascii_lowercase();
            let dom_l = tool.domain.to_ascii_lowercase();

            let mut score = 0i64;
            if name_l == q_lower || qual_l == q_lower {
                score += 500;
            } else if name_l.starts_with(&q_lower) {
                score += 200;
            } else if name_l.contains(&q_lower) {
                score += 120;
            }

            for tok in &tokens {
                if name_l == *tok {
                    score += 150;
                } else if name_l.contains(tok) {
                    score += 60;
                }
                if suite_l == *tok || dom_l == *tok {
                    score += 45;
                }
                if tool.keywords.iter().any(|k| k == tok) {
                    score += 40;
                } else if tool.keywords.iter().any(|k| k.contains(tok)) {
                    score += 20;
                }
                if desc_l.contains(tok) {
                    score += 15;
                }
            }

            if score > 0 {
                scored.push((score, idx));
            }
        }

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        scored.into_iter().take(cap).map(|(_, idx)| &self.tools[idx]).collect()
    }

    /// Execute a downstream tool respecting `ToolExecMode` safety gates.
    pub fn call_tool(
        &self,
        tool_ref: &str,
        args: &Value,
        exec_mode: ToolExecMode,
    ) -> Result<ToolCallOutcome, CatalogError> {
        let tool = self.resolve_tool(tool_ref)?;
        match exec_mode {
            ToolExecMode::ReadOnly => {
                if !tool.read_only {
                    return Err(CatalogError::MutatingBlocked(tool.qualified_id.clone()));
                }
            }
            ToolExecMode::DryRunPreview | ToolExecMode::ApprovedMutating => {
                if tool.read_only {
                    return Err(CatalogError::NotMutating(tool.qualified_id.clone()));
                }
            }
        }

        let mut arg_obj: Map<String, Value> = match args {
            Value::Null => Map::new(),
            Value::Object(m) => m.clone(),
            _ => {
                return Err(CatalogError::InvalidArguments(
                    tool.qualified_id.clone(),
                    "arguments must be a JSON object".to_string(),
                ));
            }
        };

        if exec_mode == ToolExecMode::ReadOnly
            && let Some(write_arg) = conditional_write_arg_present(tool, &arg_obj)
        {
            return Err(CatalogError::PolicyDenied(
                tool.qualified_id.clone(),
                format!(
                    "SAFETY REFUSAL: conditional write argument '{write_arg}' writes to disk and is blocked under ReadOnlyOnly policy"
                ),
            ));
        }

        // Strip any caller-supplied confirmation flags on read-only or preview calls
        // before schema validation so dry-run previews never trip additionalProperties: false.
        if matches!(exec_mode, ToolExecMode::ReadOnly | ToolExecMode::DryRunPreview) {
            arg_obj.remove("confirm_destructive");
        }

        let suite = self
            .get_suite(&tool.suite_id)
            .ok_or_else(|| CatalogError::SuiteNotFound(tool.suite_id.clone()))?;

        // Enforce pre-execution JSON Schema validation ONLY on live Ready suites
        // BEFORE injecting bridge flags (`dry_run` / `confirm_destructive`) and BEFORE
        // the `!supports_dry_run_arg` preview synthesis so invalid arguments fail with
        // `-32602` without ever spawning a downstream child process.
        if self.config.mode != CatalogMode::Offline && suite.availability == SuiteAvailability::Ready {
            let validation_instance = Value::Object(arg_obj.clone());
            guap_mcp::validate_against_schema(&tool.input_schema, &validation_instance)
                .map_err(|e| CatalogError::InvalidArguments(tool.qualified_id.clone(), e.to_string()))?;
        }

        match exec_mode {
            ToolExecMode::ReadOnly => {}
            ToolExecMode::DryRunPreview => {
                arg_obj.insert("dry_run".to_string(), Value::Bool(true));
            }
            ToolExecMode::ApprovedMutating => {
                arg_obj.insert("dry_run".to_string(), Value::Bool(false));
                arg_obj.insert("confirm_destructive".to_string(), Value::Bool(true));
            }
        }

        let exec_mode_label = match exec_mode {
            ToolExecMode::ReadOnly => "read_only",
            ToolExecMode::DryRunPreview => "dry_run_preview",
            ToolExecMode::ApprovedMutating => "approved_mutating",
        }
        .to_string();

        if self.config.mode == CatalogMode::Offline {
            return Ok(ToolCallOutcome {
                suite_id: tool.suite_id.clone(),
                tool_name: tool.tool_name.clone(),
                qualified_id: tool.qualified_id.clone(),
                exec_mode: exec_mode_label,
                simulated: true,
                payload: build_synthetic_call_payload(tool, &Value::Object(arg_obj), exec_mode),
            });
        }

        // CRITICAL SAFETY INVARIANT:
        // If staging a mutating fix (`DryRunPreview`) on a standalone suite tool whose inputSchema
        // does NOT advertise a native `dry_run` boolean property, NEVER spawn the child binary during
        // preview; return a deterministic non-executing preview plan instead!
        if exec_mode == ToolExecMode::DryRunPreview && !tool.supports_dry_run_arg {
            return Ok(ToolCallOutcome {
                suite_id: tool.suite_id.clone(),
                tool_name: tool.tool_name.clone(),
                qualified_id: tool.qualified_id.clone(),
                exec_mode: exec_mode_label,
                simulated: true,
                payload: json!({
                    "dry_run": true,
                    "simulated_preview": true,
                    "reason": "Downstream tool schema does not advertise native dry_run boolean; synthesized non-executing preview plan.",
                    "target_tool": tool.qualified_id,
                    "planned_arguments": arg_obj,
                }),
            });
        }

        let launch = suite
            .launch
            .as_ref()
            .ok_or_else(|| CatalogError::SuiteBinaryUnavailable(suite.suite_id.clone()))?;

        let extra_flags = build_downstream_extra_flags_with_rollback(
            suite,
            self.config.prefer_suite_offline_flag,
            exec_mode,
            self.config.rollback_dir.as_deref(),
            &self.config.protected_roots,
        );

        let payload_res = invoke_mcp_stdio_call(
            launch,
            &extra_flags,
            &tool.tool_name,
            &Value::Object(arg_obj.clone()),
            self.config.call_timeout,
        );

        let payload = match payload_res {
            Ok(val) => val,
            Err(StdioCallError::Other(msg))
                if exec_mode == ToolExecMode::DryRunPreview
                    && extra_flags.iter().any(|f| f == "--dry-run-only")
                    && is_unrecognized_dry_run_only_error(&msg) =>
            {
                // A suite binary that predates `--dry-run-only` must never be re-launched with
                // `--allow-mutating` just to produce a preview (C23). Return a non-executing plan.
                return Ok(ToolCallOutcome {
                    suite_id: tool.suite_id.clone(),
                    tool_name: tool.tool_name.clone(),
                    qualified_id: tool.qualified_id.clone(),
                    exec_mode: exec_mode_label,
                    simulated: true,
                    payload: json!({
                        "dry_run": true,
                        "simulated_preview": true,
                        "reason": "Suite binary does not support --dry-run-only; refusing to escalate a preview to --allow-mutating. Synthesized non-executing preview plan.",
                        "target_tool": tool.qualified_id,
                        "planned_arguments": arg_obj,
                    }),
                });
            }
            Err(err) => return Err(map_stdio_call_error(&tool.qualified_id, err)),
        };

        Ok(ToolCallOutcome {
            suite_id: tool.suite_id.clone(),
            tool_name: tool.tool_name.clone(),
            qualified_id: tool.qualified_id.clone(),
            exec_mode: exec_mode_label,
            simulated: false,
            payload,
        })
    }

    /// Invoke downstream JSON-RPC `"guap/rollback"` using a captured [`guap_mcp::RollbackSnapshot`].
    pub fn rollback_tool(
        &self,
        suite_id: &str,
        snapshot: &guap_mcp::RollbackSnapshot,
        exec_mode: ToolExecMode,
    ) -> Result<ToolCallOutcome, CatalogError> {
        let qualified_id = format!("{suite_id}/{}", snapshot.action);
        if exec_mode == ToolExecMode::ReadOnly {
            return Err(CatalogError::MutatingBlocked(qualified_id));
        }
        if !snapshot.restorable {
            return Err(CatalogError::InvalidArguments(
                qualified_id,
                format!("rollback snapshot '{}' is marked non-restorable", snapshot.snapshot_id),
            ));
        }

        let suite = self
            .get_suite(suite_id)
            .ok_or_else(|| CatalogError::SuiteNotFound(suite_id.to_string()))?;

        let exec_mode_label = match exec_mode {
            ToolExecMode::ReadOnly => unreachable!(),
            ToolExecMode::DryRunPreview => "dry_run_preview",
            ToolExecMode::ApprovedMutating => "approved_mutating",
        }
        .to_string();

        if self.config.mode == CatalogMode::Offline {
            let payload = match exec_mode {
                ToolExecMode::DryRunPreview => json!({
                    "dry_run": true,
                    "would_rollback": true,
                    "rolled_back": false,
                    "snapshot_id": snapshot.snapshot_id,
                    "action": snapshot.action,
                    "target": snapshot.target,
                    "restore_hint": snapshot.restore_hint,
                    "before_state": snapshot.before_state,
                }),
                ToolExecMode::ApprovedMutating => json!({
                    "dry_run": false,
                    "applied": true,
                    "rolled_back": true,
                    "snapshot_id": snapshot.snapshot_id,
                    "action": snapshot.action,
                    "target": snapshot.target,
                    "restore_hint": snapshot.restore_hint,
                    "restored_state": snapshot.before_state,
                }),
                ToolExecMode::ReadOnly => unreachable!(),
            };
            return Ok(ToolCallOutcome {
                suite_id: suite.suite_id.clone(),
                tool_name: snapshot.action.clone(),
                qualified_id,
                exec_mode: exec_mode_label,
                simulated: true,
                payload,
            });
        }

        let launch = suite
            .launch
            .as_ref()
            .ok_or_else(|| CatalogError::SuiteBinaryUnavailable(suite.suite_id.clone()))?;
        let extra_flags = build_downstream_extra_flags_with_rollback(
            suite,
            self.config.prefer_suite_offline_flag,
            exec_mode,
            self.config.rollback_dir.as_deref(),
            &self.config.protected_roots,
        );
        let params = match exec_mode {
            ToolExecMode::DryRunPreview => json!({
                "snapshot": snapshot,
                "dry_run": true,
            }),
            ToolExecMode::ApprovedMutating => json!({
                "snapshot": snapshot,
                "dry_run": false,
                "confirm_destructive": true,
            }),
            ToolExecMode::ReadOnly => unreachable!(),
        };

        let payload_res =
            invoke_mcp_stdio_method(launch, &extra_flags, "guap/rollback", params, self.config.call_timeout);

        let payload = match payload_res {
            Ok(val) => val,
            Err(StdioCallError::Other(msg))
                if exec_mode == ToolExecMode::DryRunPreview
                    && extra_flags.iter().any(|f| f == "--dry-run-only")
                    && is_unrecognized_dry_run_only_error(&msg) =>
            {
                // Never escalate a rollback preview to `--allow-mutating` (C23).
                return Ok(ToolCallOutcome {
                    suite_id: suite.suite_id.clone(),
                    tool_name: snapshot.action.clone(),
                    qualified_id,
                    exec_mode: exec_mode_label,
                    simulated: true,
                    payload: json!({
                        "dry_run": true,
                        "simulated_preview": true,
                        "would_rollback": true,
                        "rolled_back": false,
                        "reason": "Suite binary does not support --dry-run-only; refusing to escalate a rollback preview to --allow-mutating.",
                        "snapshot_id": snapshot.snapshot_id,
                        "action": snapshot.action,
                        "target": snapshot.target,
                        "restore_hint": snapshot.restore_hint,
                        "before_state": snapshot.before_state,
                    }),
                });
            }
            Err(err) => return Err(map_stdio_call_error(&qualified_id, err)),
        };

        Ok(ToolCallOutcome {
            suite_id: suite.suite_id.clone(),
            tool_name: snapshot.action.clone(),
            qualified_id,
            exec_mode: exec_mode_label,
            simulated: false,
            payload,
        })
    }

    pub fn table_providers(catalog: Arc<Self>) -> Vec<Arc<dyn TableProvider>> {
        vec![
            Arc::new(SuitesTableProvider {
                catalog: Arc::clone(&catalog),
            }),
            Arc::new(ToolsTableProvider { catalog }),
        ]
    }

    pub(super) fn finalize_indexes(
        mut suites: Vec<DiscoveredSuite>,
        tools: Vec<IndexedTool>,
        config: CatalogConfig,
    ) -> Self {
        let mut by_qualified = BTreeMap::new();
        let mut by_bare_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, tool) in tools.iter().enumerate() {
            by_qualified.insert(tool.qualified_id.to_ascii_lowercase(), idx);
            by_bare_name.entry(tool.tool_name.clone()).or_default().push(idx);
        }
        for suite in &mut suites {
            suite.readonly_count = tools
                .iter()
                .filter(|t| t.suite_id == suite.suite_id && t.read_only)
                .count();
            suite.mutating_count = tools
                .iter()
                .filter(|t| t.suite_id == suite.suite_id && !t.read_only)
                .count();
        }
        Self {
            config,
            suites,
            tools,
            by_qualified,
            by_bare_name,
        }
    }

    pub(super) fn build_live(config: CatalogConfig) -> Self {
        let mut suites = Vec::with_capacity(KNOWN_SUITES.len());
        let mut all_tools = Vec::new();

        for spec in KNOWN_SUITES {
            let meta = read_suite_metadata(config.workspace_root.as_deref(), spec);
            let version = meta
                .as_ref()
                .and_then(|m| m.get("version").and_then(Value::as_str))
                .unwrap_or("0.1.0")
                .to_string();
            let description = meta
                .as_ref()
                .and_then(|m| m.get("description").and_then(Value::as_str))
                .unwrap_or(spec.domain)
                .to_string();

            let launch =
                locate_suite_mcp_binary(config.workspace_root.as_deref(), spec, config.prefer_release_binaries);
            let mut discovered_tools: Vec<IndexedTool> = Vec::new();
            let mut availability = SuiteAvailability::Missing;

            if let Some(ref launch_spec) = launch
                && let Ok(raw_tools) = probe_suite_tools(launch_spec)
            {
                for raw in raw_tools {
                    if let Some(indexed) = parse_raw_tool(spec, &raw) {
                        discovered_tools.push(indexed);
                    }
                }
                if let Some(ref meta_val) = meta {
                    enrich_probed_tools_with_metadata(spec, &mut discovered_tools, meta_val);
                }
                availability = SuiteAvailability::Ready;
            }

            if discovered_tools.is_empty()
                && let Some(ref meta_val) = meta
            {
                discovered_tools = parse_metadata_v2_tools(spec, meta_val);
                if availability == SuiteAvailability::Missing {
                    availability = SuiteAvailability::MetadataOnly;
                }
            }

            all_tools.extend(discovered_tools);
            suites.push(DiscoveredSuite {
                suite_id: spec.suite_id.to_string(),
                portal: spec.portal.to_string(),
                domain: spec.domain.to_string(),
                version,
                description,
                availability,
                launch,
                supports_allow_mutating_flag: spec.supports_allow_mutating_flag,
                supports_offline_flag: spec.supports_offline_flag,
                supports_rollback_dir: spec.supports_rollback_dir,
                readonly_count: 0,
                mutating_count: 0,
            });
        }

        Self::finalize_indexes(suites, all_tools, config)
    }

    pub(super) fn build_offline(config: CatalogConfig) -> Self {
        let mut suites = Vec::with_capacity(KNOWN_SUITES.len());
        let mut tools = Vec::new();

        for spec in KNOWN_SUITES {
            suites.push(DiscoveredSuite {
                suite_id: spec.suite_id.to_string(),
                portal: spec.portal.to_string(),
                domain: spec.domain.to_string(),
                version: if spec.suite_id == "mail2rust" {
                    "3.5.0".to_string()
                } else if spec.suite_id == "mail2mail" {
                    "2.3.0".to_string()
                } else if spec.suite_id == "chrome2rust" {
                    "0.2.2".to_string()
                } else {
                    "0.1.0".to_string()
                },
                description: format!("Synthetic offline fixture for {} ({})", spec.suite_id, spec.domain),
                availability: SuiteAvailability::SyntheticOffline,
                launch: None,
                supports_allow_mutating_flag: spec.supports_allow_mutating_flag,
                supports_offline_flag: spec.supports_offline_flag,
                supports_rollback_dir: spec.supports_rollback_dir,
                readonly_count: 0,
                mutating_count: 0,
            });
            tools.extend(synthetic_tools_for_suite(spec));
        }

        Self::finalize_indexes(suites, tools, config)
    }
}
