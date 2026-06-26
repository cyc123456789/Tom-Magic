// ── i18n ─────────────────────────────────────────────
const LANG = {
  'zh-TW': {
    // Nav
    nav_ask: '詢問 AI', nav_pivot: 'IOC 樞紐', nav_hunt: '威脅獵捕',
    nav_actor: '威脅組織', nav_search: '搜尋', nav_ingest: '資料匯入',
    // Bottom nav
    bnav_ask: '詢問', bnav_pivot: '樞紐', bnav_hunt: '威脅獵捕',
    bnav_actor: '組織', bnav_search: '搜尋',
    // Welcome
    welcome_title: 'Tom Magic 威脅情報助手',
    welcome_sub: '針對 OpenCTI 中建立索引的威脅行為者、指標與報告提出問題。',
    chip_actors: '威脅行為者', chip_malware: '惡意程式指標', chip_reports: '最新報告',
    ph_ask: '詢問威脅情報相關問題…',
    hint_enter: 'Enter 送出 · Shift+Enter 換行',
    // Pivot
    pivot_h2: 'IOC 樞紐分析',
    pivot_desc: '輸入一個或多個 IP、網域、雜湊值或 URL（每行一個），查詢相關威脅行為者、惡意程式、行動與報告。',
    ph_pivot: '192.168.1.1\nevil.com\nd41d8cd98f…\n（每行一個 IOC）',
    btn_pivot: '樞紐分析',
    pivot_ai_btn: 'AI 分析',
    pivot_hunt_btn: '帶入威脅獵捕',
    pivot_analyzing: '分析中…',
    pivot_graph_btn: '關係圖',
    pivot_graph_hide: '隱藏圖',
    // Alert
    nav_alert: 'SIEM 告警', bnav_alert: '告警',
    alert_h2: 'SIEM 告警情資富化',
    alert_desc: '貼上原始告警（JSON、Syslog、CEF、純文字），自動萃取 IOC 並即時查詢 OpenCTI 情資。',
    ph_alert: '貼上 SIEM 告警、Syslog、CEF 或任何含有 IOC 的文字…',
    btn_alert_enrich: '富化分析',
    alert_extracting: '萃取 IOC 中…',
    alert_pivoting: '查詢 OpenCTI 中…',
    alert_summarizing: '生成評估報告中…',
    alert_iocs_label: '萃取的 IOC',
    alert_triage_label: 'AI 分級評估',
    alert_pivot_label: 'IOC 樞紐詳情',
    alert_no_iocs: '未從告警中萃取到 IOC',
    err_alert: '富化分析失敗，請確認 LLM 及 OpenCTI 連線。',
    // Hunt
    hunt_h2: '威脅獵捕規則產生器',
    hunt_desc: '利用 AI 從 IOC 及 MITRE ATT&CK TTP 產生偵測規則。',
    hunt_label_iocs: 'IOC 指標', hunt_hint_line: '每行一個',
    hunt_label_ttps: 'ATT&CK TTP',
    hunt_label_ctx: '背景說明', hunt_hint_opt: '選填',
    hunt_label_platform: '平台',
    ph_hunt_iocs: '192.168.1.1\nevil.com\nd41d8cd98f…',
    ph_hunt_ctx: '例：針對金融業、PowerShell 載入器…',
    opt_sigma: 'Sigma（通用）', opt_indicators: '指標',
    opt_reports: '報告', opt_threats: '威脅行為者',
    btn_generate: '產生規則',
    // Actor
    actor_h2: '威脅組織側寫',
    actor_desc: '從 OpenCTI 提取威脅行為者的完整側寫，包含 TTP、惡意程式、行動及指標。',
    btn_actor: '載入側寫',
    btn_actor_list: '列出全部威脅者',
    // Search
    search_h2: '搜尋 OpenCTI',
    search_desc: '直接查詢 OpenCTI 中的指標、報告及威脅行為者。',
    ph_search: '搜尋關鍵字…',
    btn_search: '搜尋',
    // Ingest
    ingest_h2: '資料匯入',
    ingest_desc: '從 OpenCTI 擷取資料並建立向量索引，供 RAG 查詢使用。',
    ph_ingest: '要匯入的主題（例：ransomware、APT28）…',
    btn_ingest: '匯入',
    // Graph RAG
    nav_graph: '關係圖', bnav_graph: '圖譜',
    graph_h2: '威脅關係圖譜',
    graph_desc: '輸入組織名稱、威脅行為者或 IOC，展開多跳關聯圖，分析攻擊鏈與威脅生態。',
    ph_graph: 'APT28 · Lazarus Group · 192.168.1.1 · evil.com…',
    btn_graph: '建立圖譜',
    graph_hop1: '1 跳', graph_hop2: '2 跳', graph_hop3: '3 跳',
    graph_building: '建立圖譜中…',
    graph_nodes: '節點', graph_edges: '關係',
    graph_ai_btn: 'AI 分析',
    graph_analyzing: '分析中…',
    graph_node_detail: '節點詳情',
    graph_not_found: '在 OpenCTI 中找不到此實體，請嘗試其他名稱或 IOC。',
    graph_empty: '圖譜為空，此實體無關聯資料。',
    err_graph: '建立圖譜失敗，請確認 OpenCTI 連線。',
    // Legend
    graph_legend_actor: '威脅行為者', graph_legend_malware: '惡意程式',
    graph_legend_campaign: '攻擊行動', graph_legend_indicator: 'IOC 指標',
    graph_legend_ttp: 'ATT&CK TTP', graph_legend_report: '報告',
    graph_legend_identity: '組織/產業', graph_legend_vuln: '漏洞',
    nav_logs: '記錄',
    logs_h2: '查詢記錄', logs_desc: 'AI 詢問與威脅狩獵的歷史記錄',
    logs_tab_ask: '詢問 AI', logs_tab_mitre: '知識庫', logs_tab_hunt: '威脅獵捕',
    btn_rag_refresh: '更新 RAG', rag_refreshing: '向量庫更新中…', rag_refresh_done: '更新完成',
    logs_search_ph: '搜尋問題、回答、平台…', logs_no_match: '沒有符合的記錄',
    // Dashboard
    dash_h2: '威脅情資儀表板', dash_desc: 'OpenCTI 情報庫即時概覽',
    nav_dashboard: '儀表板', bnav_dashboard: '儀表板',
    dash_recent_reports: '最新報告', dash_top_actors: '活躍威脅者',
    dash_loading: '載入中…', dash_no_reports: '尚無報告', dash_no_actors: '尚無威脅者',
    dash_stat_ask: 'AI 詢問', dash_stat_hunt: '獵捕規則', dash_stat_actors: '威脅者', dash_stat_reports: '報告',
    // Regional / state-nexus
    nav_regional: '共產駭客', reg_h2: '共產駭客威脅', reg_desc: '中國 / 俄羅斯 / 北韓 國家級駭客組織，及其對台灣與政府軍方的鎖定情形。',
    reg_filter: '篩選', reg_filter_all: '全部組織', reg_filter_tw: '針對台灣', reg_filter_gm: '針對政府/軍方',
    reg_nexus_cn: '中國', reg_nexus_ru: '俄羅斯', reg_nexus_kp: '北韓',
    reg_note: '歸因採用已知 APT 別名清單，並即時解析 OpenCTI 的 targets 關係。',
    reg_loading: '分析國家級威脅組織中…', reg_empty: 'OpenCTI 中尚未找到符合的國家級駭客組織。',
    reg_stat_total: '國家級組織', reg_stat_tw: '針對台灣', reg_stat_gm: '針對政府/軍方', reg_stat_reports: '台灣相關報告',
    reg_targets_tw: '鎖定台灣目標', reg_targets_gm: '鎖定政府/軍方', reg_targets: '已知目標',
    reg_aliases: '別名', reg_tw_reports: '台灣相關情報報告', reg_no_match: '此篩選條件下無符合組織。',
    reg_badge_tw: '台灣', reg_badge_gm: '政府/軍方', err_regional: '載入失敗，請確認 OpenCTI 連線。',
    // Timeline
    nav_timeline: '時間軸', tl_h2: '活動時間軸', tl_desc: '輸入威脅組織或攻擊行動名稱，視覺化其活動歷程：首次/最後觀察、關聯攻擊行動與情報報告發布。',
    btn_timeline: '建立時間軸', tl_loading: '建立時間軸中…', tl_not_found: '找不到此威脅組織或攻擊行動。',
    tl_empty: '此組織在 OpenCTI 中沒有可用的日期資訊。', err_timeline: '載入失敗，請確認 OpenCTI 連線。',
    tl_legend_actor: '威脅組織活動', tl_legend_campaign: '攻擊行動', tl_legend_report: '情報報告',
    tl_span: '活動期間', tl_events: '事件', tl_campaigns: '攻擊行動', tl_reports: '報告',
    // Command palette
    cmdk_ph: '跳到功能、查詢 IOC 或威脅組織…', cmdk_nav: '前往', cmdk_actions: '快速操作',
    cmdk_pivot_this: '樞紐分析此 IOC', cmdk_actor_this: '查詢威脅組織', cmdk_timeline_this: '查看活動時間軸',
    cmdk_empty: '無相符結果',
    // MITRE knowledge base
    nav_mitre: '知識庫', mitre_h2: 'ATT&CK / CAR 知識庫',
    mitre_mode_matrix: 'Matrix', mitre_mode_attck: 'ATT&CK', mitre_mode_car: 'CAR', mitre_mode_ask: 'AI 詢問',
    mitre_search_ph: '搜尋 / 篩選技術名稱或 T 編號…', mitre_all_tactics: '全部戰術',
    mitre_all_platforms: '全部平台', mitre_loading_matrix: '載入矩陣…',
    mitre_ask_desc: '用自然語言詢問 ATT&CK 技術或 CAR 偵測分析。',
    mitre_ask_ph: '例如：偵測 PowerShell 惡意執行有哪些 CAR 分析？', mitre_ask_btn: '詢問 AI',
    mitre_update_btn: '更新資料', mitre_update_note: '從 MITRE 官方來源抓取最新 ATT&CK 與 CAR。也可用 scripts/update_mitre.py 定期排程。',
    mitre_techniques: '技術', mitre_car_analytics: 'CAR 分析', mitre_updated: '更新於',
    mitre_searching: '搜尋中…', mitre_asking: 'AI 分析中…', mitre_no_results: '無相符結果，請先更新資料或換個關鍵字。',
    mitre_updating: '正在從 MITRE 抓取資料（約需 1–2 分鐘）…', mitre_update_done: '更新完成',
    mitre_tactics: '戰術', mitre_platforms: '平台', mitre_data_sources: '資料來源', mitre_detection: '偵測方式',
    mitre_mitigations: '緩解措施', mitre_procedures: 'Procedure 範例', mitre_detection_refs: '偵測策略', mitre_no_desc: '（無描述）',
    mitre_detection_hint: '尚無偵測策略資料 — 請點「更新資料」以載入 ATT&CK 最新偵測元件。',
    mitre_covers: '對應技術', mitre_implementations: '偵測實作', mitre_empty_kb: '知識庫尚無資料，請點「更新資料」。',
    mitre_cited: '參考依據', err_mitre: '操作失敗，請稍後再試。',
    // Score
    score_h2: 'IOC 風險評分', score_desc: '批次輸入 IOC，自動計算風險分數與威脅等級。',
    nav_score: 'IOC 評分', bnav_score: '評分',
    ph_score: '192.168.1.1\nevil.com\nd41d8cd98f…\n（每行一個 IOC）',
    btn_score: '評分', score_scoring: '評分中…',
    risk_critical: '嚴重', risk_high: '高風險', risk_medium: '中風險', risk_low: '低風險', risk_unknown: '未知',
    score_not_found: '未在 OpenCTI 找到', score_no_input: '請輸入至少一個 IOC',
    err_score: '評分失敗，請確認 OpenCTI 連線。',
    // Compare
    compare_h2: '威脅組織比較', compare_desc: '並排比較兩個威脅行為者的 TTP、惡意程式、攻擊行動與目標產業。',
    nav_compare: '比較', bnav_compare: '比較',
    btn_compare: '比較', compare_vs: 'VS',
    compare_similarity: '相似度', compare_shared: '共同', compare_unique: '獨有',
    compare_loading: '比較中…', compare_not_found: '找不到其中一個或兩個威脅者。',
    err_compare: '比較失敗，請確認 OpenCTI 連線。',
    compare_need_both: '請輸入兩個威脅者名稱。',
    // ATT&CK
    attck_h2: 'MITRE ATT&CK 熱圖', attck_desc: 'OpenCTI 中已收錄的 ATT&CK 戰術與技術分佈圖。',
    nav_attck: 'ATT&CK', bnav_attck: 'ATT&CK',
    btn_attck_load: '載入熱圖', attck_loading: '載入 ATT&CK 資料中…',
    attck_total: '共收錄技術數',
    attck_no_data: 'OpenCTI 中尚無 ATT&CK 資料，請先匯入威脅情報。',
    err_attck: '載入失敗，請確認 OpenCTI 連線。',
    // Dynamic render strings
    found: '已找到', not_found: '未找到',
    sec_threat_actors: '威脅行為者', sec_malware: '惡意程式與工具',
    sec_campaigns: '攻擊行動', sec_reports: '報告', sec_related_iocs: '相關 IOC',
    sec_ttps: 'ATT&CK TTP', sec_tools: '工具', sec_indicators: '指標',
    sec_sectors: '目標產業', sec_countries: '目標國家',
    sources_label: '資料來源',
    also_known_as: '又稱：',
    stat_soph: '複雜程度', stat_res: '資源等級', stat_motiv: '主要動機',
    stat_first: '首次發現', stat_last: '最後發現',
    no_records: '在 OpenCTI 中找不到此 IOC 的紀錄。',
    found_no_links: '已在 OpenCTI 找到，但無相關連結實體。',
    no_relation: '找不到關聯資料。',
    no_answer: '_未取得回答。_',
    no_results: '找不到結果。',
    no_desc: '（無說明）',
    actor_not_found: '在 OpenCTI 中找不到威脅行為者「{name}」。',
    docs_ingested: '筆文件已匯入，查詢主題：',
    err_llm: '無法取得回應，請確認 LLM 伺服器是否運作中。',
    err_pivot: 'IOC 樞紐分析失敗，請確認 OpenCTI 連線。',
    err_hunt: '規則產生失敗，請確認 LLM 伺服器是否運作中。',
    err_actor: '側寫載入失敗，請確認 OpenCTI 連線。',
    err_search: '搜尋失敗，請確認 OpenCTI 連線。',
    err_ingest: '資料匯入失敗，請確認 OpenCTI 連線。',
    need_ioc_ttp: '請至少輸入一個 IOC 或 TTP。',
  },
  'en': {
    nav_ask: 'Ask AI', nav_pivot: 'IOC Pivot', nav_hunt: 'Hunt',
    nav_actor: 'Actor', nav_search: 'Search', nav_ingest: 'Ingest',
    bnav_ask: 'Ask', bnav_pivot: 'Pivot', bnav_hunt: 'Hunt',
    bnav_actor: 'Actor', bnav_search: 'Search',
    welcome_title: 'Tom Magic Intelligence Assistant',
    welcome_sub: 'Ask questions about threat actors, indicators, and reports indexed from OpenCTI.',
    chip_actors: 'Threat actors', chip_malware: 'Malware indicators', chip_reports: 'Latest reports',
    ph_ask: 'Ask about threat intelligence…',
    hint_enter: 'Enter to send · Shift+Enter for new line',
    pivot_h2: 'IOC Pivot',
    pivot_desc: 'Enter one or more IPs, domains, hashes, or URLs (one per line) to find related threat actors, malware, campaigns, and reports.',
    ph_pivot: '192.168.1.1\nevil.com\nd41d8cd98f…\n(one IOC per line)',
    btn_pivot: 'Pivot',
    pivot_ai_btn: 'AI Analysis',
    pivot_hunt_btn: 'Send to Hunt',
    pivot_analyzing: 'Analyzing…',
    pivot_graph_btn: 'Graph',
    pivot_graph_hide: 'Hide Graph',
    // Alert
    nav_alert: 'SIEM Alert', bnav_alert: 'Alert',
    alert_h2: 'SIEM Alert Enrichment',
    alert_desc: 'Paste a raw alert (JSON, Syslog, CEF, plain text) to auto-extract IOCs and enrich with real-time OpenCTI intelligence.',
    ph_alert: 'Paste SIEM alert, Syslog, CEF, or any text containing IOCs…',
    btn_alert_enrich: 'Enrich',
    alert_extracting: 'Extracting IOCs…',
    alert_pivoting: 'Querying OpenCTI…',
    alert_summarizing: 'Generating triage report…',
    alert_iocs_label: 'Extracted IOCs',
    alert_triage_label: 'AI Triage Assessment',
    alert_pivot_label: 'IOC Pivot Details',
    alert_no_iocs: 'No IOCs extracted from alert',
    err_alert: 'Enrichment failed. Check LLM and OpenCTI connection.',
    hunt_h2: 'Hunt Query Generator',
    hunt_desc: 'Generate detection rules from IOCs and MITRE ATT&CK TTPs using AI.',
    hunt_label_iocs: 'IOCs', hunt_hint_line: 'one per line',
    hunt_label_ttps: 'ATT&CK TTPs',
    hunt_label_ctx: 'Context', hunt_hint_opt: 'optional',
    hunt_label_platform: 'Platform',
    ph_hunt_iocs: '192.168.1.1\nevil.com\nd41d8cd98f…',
    ph_hunt_ctx: 'e.g. targeting financial sector, PowerShell dropper…',
    opt_sigma: 'Sigma (universal)', opt_indicators: 'Indicators',
    opt_reports: 'Reports', opt_threats: 'Threat Actors',
    btn_generate: 'Generate Rule',
    actor_h2: 'Actor Profile',
    actor_desc: 'Pull a structured threat actor profile — TTPs, malware, campaigns, and indicators from OpenCTI.',
    btn_actor: 'Load Profile',
    btn_actor_list: 'All Threat Actors',
    search_h2: 'Search OpenCTI',
    search_desc: 'Query indicators, reports, and threat actors directly from OpenCTI.',
    ph_search: 'Search term…',
    btn_search: 'Search',
    ingest_h2: 'Ingest Data',
    ingest_desc: 'Pull data from OpenCTI and index it into the vector store for RAG queries.',
    ph_ingest: 'Topic to ingest (e.g. ransomware, APT28)…',
    btn_ingest: 'Ingest',
    // Graph RAG
    nav_graph: 'Graph', bnav_graph: 'Graph',
    graph_h2: 'Threat Intelligence Graph',
    graph_desc: 'Enter an organization, threat actor, or IOC to expand a multi-hop relationship graph and analyze the attack chain.',
    ph_graph: 'APT28 · Lazarus Group · 192.168.1.1 · evil.com…',
    btn_graph: 'Build Graph',
    graph_hop1: '1 hop', graph_hop2: '2 hops', graph_hop3: '3 hops',
    graph_building: 'Building graph…',
    graph_nodes: 'nodes', graph_edges: 'edges',
    graph_ai_btn: 'AI Analysis',
    graph_analyzing: 'Analyzing…',
    graph_node_detail: 'Node Detail',
    graph_not_found: 'Entity not found in OpenCTI. Try a different name or IOC.',
    graph_empty: 'Graph is empty — no related entities found for this seed.',
    err_graph: 'Failed to build graph. Check OpenCTI connection.',
    graph_legend_actor: 'Threat Actor', graph_legend_malware: 'Malware',
    graph_legend_campaign: 'Campaign', graph_legend_indicator: 'IOC',
    graph_legend_ttp: 'ATT&CK TTP', graph_legend_report: 'Report',
    graph_legend_identity: 'Identity/Sector', graph_legend_vuln: 'Vulnerability',
    nav_logs: 'Logs',
    logs_h2: 'Query Logs', logs_desc: 'History of AI queries and threat hunt generations',
    logs_tab_ask: 'Ask AI', logs_tab_mitre: 'Knowledge', logs_tab_hunt: 'Hunt',
    btn_rag_refresh: 'Refresh RAG', rag_refreshing: 'Updating vector store…', rag_refresh_done: 'Update complete',
    logs_search_ph: 'Search questions, answers, platform…', logs_no_match: 'No matching logs',
    // Dashboard
    dash_h2: 'Threat Intelligence Dashboard', dash_desc: 'Real-time overview of OpenCTI knowledge base',
    nav_dashboard: 'Dashboard', bnav_dashboard: 'Dashboard',
    dash_recent_reports: 'Recent Reports', dash_top_actors: 'Active Threat Actors',
    dash_loading: 'Loading…', dash_no_reports: 'No reports yet', dash_no_actors: 'No actors yet',
    dash_stat_ask: 'AI Queries', dash_stat_hunt: 'Hunt Rules', dash_stat_actors: 'Actors', dash_stat_reports: 'Reports',
    // Regional / state-nexus
    nav_regional: 'State Actors', reg_h2: 'State-Nexus Threats', reg_desc: 'PRC / Russia / DPRK state-sponsored APT groups and their targeting of Taiwan and government/military sectors.',
    reg_filter: 'Filter', reg_filter_all: 'All Groups', reg_filter_tw: 'Targets Taiwan', reg_filter_gm: 'Targets Gov/Mil',
    reg_nexus_cn: 'China', reg_nexus_ru: 'Russia', reg_nexus_kp: 'North Korea',
    reg_note: 'Attribution uses a curated APT alias list plus live OpenCTI "targets" relationship resolution.',
    reg_loading: 'Analyzing state-nexus threat groups…', reg_empty: 'No matching state-nexus groups found in OpenCTI.',
    reg_stat_total: 'State Groups', reg_stat_tw: 'Target Taiwan', reg_stat_gm: 'Target Gov/Mil', reg_stat_reports: 'Taiwan Reports',
    reg_targets_tw: 'Taiwan targets', reg_targets_gm: 'Gov/Military targets', reg_targets: 'Known targets',
    reg_aliases: 'Aliases', reg_tw_reports: 'Taiwan-related Intelligence Reports', reg_no_match: 'No groups match this filter.',
    reg_badge_tw: 'TAIWAN', reg_badge_gm: 'GOV/MIL', err_regional: 'Failed to load. Check OpenCTI connection.',
    // Timeline
    nav_timeline: 'Timeline', tl_h2: 'Activity Timeline', tl_desc: 'Enter a threat actor or campaign name to visualize its activity history: first/last seen, linked campaigns, and report publications.',
    btn_timeline: 'Build Timeline', tl_loading: 'Building timeline…', tl_not_found: 'Threat actor or campaign not found.',
    tl_empty: 'No date information available for this entity in OpenCTI.', err_timeline: 'Failed to load. Check OpenCTI connection.',
    tl_legend_actor: 'Actor activity', tl_legend_campaign: 'Campaign', tl_legend_report: 'Report',
    tl_span: 'Active span', tl_events: 'Events', tl_campaigns: 'Campaigns', tl_reports: 'Reports',
    // Command palette
    cmdk_ph: 'Jump to a feature, look up an IOC or actor…', cmdk_nav: 'Navigate', cmdk_actions: 'Quick actions',
    cmdk_pivot_this: 'Pivot this IOC', cmdk_actor_this: 'Look up actor', cmdk_timeline_this: 'View activity timeline',
    cmdk_empty: 'No matches',
    // MITRE knowledge base
    nav_mitre: 'Knowledge', mitre_h2: 'ATT&CK / CAR Knowledge Base',
    mitre_mode_matrix: 'Matrix', mitre_mode_attck: 'ATT&CK', mitre_mode_car: 'CAR', mitre_mode_ask: 'Ask AI',
    mitre_search_ph: 'Filter by technique name or T-ID…', mitre_all_tactics: 'All tactics',
    mitre_all_platforms: 'All platforms', mitre_loading_matrix: 'Loading matrix…',
    mitre_ask_desc: 'Ask in natural language about ATT&CK techniques or CAR detection analytics.',
    mitre_ask_ph: 'e.g. Which CAR analytics detect malicious PowerShell?', mitre_ask_btn: 'Ask AI',
    mitre_update_btn: 'Update data', mitre_update_note: 'Fetch latest ATT&CK + CAR from official MITRE sources. Schedule scripts/update_mitre.py for periodic updates.',
    mitre_techniques: 'Techniques', mitre_car_analytics: 'CAR Analytics', mitre_updated: 'Updated',
    mitre_searching: 'Searching…', mitre_asking: 'AI analyzing…', mitre_no_results: 'No matches. Update data or try another keyword.',
    mitre_updating: 'Fetching from MITRE (this takes 1–2 min)…', mitre_update_done: 'Update complete',
    mitre_tactics: 'Tactics', mitre_platforms: 'Platforms', mitre_data_sources: 'Data sources', mitre_detection: 'Detection',
    mitre_mitigations: 'Mitigations', mitre_procedures: 'Procedure Examples', mitre_detection_refs: 'Detection Strategy', mitre_no_desc: '(no description)',
    mitre_detection_hint: 'No detection data yet — click "Update data" to load ATT&CK detection components.',
    mitre_covers: 'Covers', mitre_implementations: 'Implementations', mitre_empty_kb: 'Knowledge base is empty — click "Update data".',
    mitre_cited: 'References', err_mitre: 'Operation failed, please try again.',
    // Score
    score_h2: 'IOC Risk Scoring', score_desc: 'Batch score IOCs and triage by threat level.',
    nav_score: 'IOC Score', bnav_score: 'Score',
    ph_score: '192.168.1.1\nevil.com\nd41d8cd98f…\n(one IOC per line)',
    btn_score: 'Score', score_scoring: 'Scoring…',
    risk_critical: 'CRITICAL', risk_high: 'HIGH', risk_medium: 'MEDIUM', risk_low: 'LOW', risk_unknown: 'UNKNOWN',
    score_not_found: 'Not found in OpenCTI', score_no_input: 'Enter at least one IOC',
    err_score: 'Scoring failed. Check OpenCTI connection.',
    // Compare
    compare_h2: 'Actor Comparison', compare_desc: 'Compare two threat actors side-by-side: TTPs, malware, campaigns, and target sectors.',
    nav_compare: 'Compare', bnav_compare: 'Compare',
    btn_compare: 'Compare', compare_vs: 'VS',
    compare_similarity: 'Similarity', compare_shared: 'Shared', compare_unique: 'Unique',
    compare_loading: 'Comparing…', compare_not_found: 'One or both actors not found.',
    err_compare: 'Comparison failed. Check OpenCTI connection.',
    compare_need_both: 'Enter both actor names.',
    // ATT&CK
    attck_h2: 'MITRE ATT&CK Heatmap', attck_desc: 'ATT&CK tactics and techniques indexed in OpenCTI.',
    nav_attck: 'ATT&CK', bnav_attck: 'ATT&CK',
    btn_attck_load: 'Load Heatmap', attck_loading: 'Loading ATT&CK data…',
    attck_total: 'Total techniques indexed',
    attck_no_data: 'No ATT&CK data in OpenCTI yet. Ingest threat intelligence first.',
    err_attck: 'Failed to load. Check OpenCTI connection.',
    found: 'Found', not_found: 'Not found',
    sec_threat_actors: 'Threat Actors', sec_malware: 'Malware & Tools',
    sec_campaigns: 'Campaigns', sec_reports: 'Reports', sec_related_iocs: 'Related IOCs',
    sec_ttps: 'ATT&CK TTPs', sec_tools: 'Tools', sec_indicators: 'Indicators',
    sec_sectors: 'Target Sectors', sec_countries: 'Countries',
    sources_label: 'Sources',
    also_known_as: 'Also known as: ',
    stat_soph: 'Sophistication', stat_res: 'Resources', stat_motiv: 'Motivation',
    stat_first: 'First seen', stat_last: 'Last seen',
    no_records: 'No records found in OpenCTI for this IOC.',
    found_no_links: 'Found in OpenCTI but no related entities linked.',
    no_relation: 'No relationship data found.',
    no_answer: '_No answer returned._',
    no_results: 'No results found.',
    no_desc: 'No description',
    actor_not_found: 'Actor "{name}" not found in OpenCTI.',
    docs_ingested: 'documents ingested for',
    err_llm: 'Failed to get a response. Check the LLM server.',
    err_pivot: 'Failed to pivot IOC. Check OpenCTI connection.',
    err_hunt: 'Failed to generate query. Check the LLM server.',
    err_actor: 'Failed to load actor profile. Check OpenCTI connection.',
    err_search: 'Search failed. Check OpenCTI connection.',
    err_ingest: 'Ingest failed. Check OpenCTI connection.',
    need_ioc_ttp: 'Please enter at least one IOC or TTP.',
  },
};

let currentLang = localStorage.getItem('pycti-lang') || 'zh-TW';

// DOM helper (defined early — used by theme/command-palette init below)
const $ = id => document.getElementById(id);

function t(key, vars = {}) {
  let s = LANG[currentLang]?.[key] ?? LANG.en[key] ?? key;
  for (const [k, v] of Object.entries(vars)) s = s.replace(`{${k}}`, v);
  return s;
}

function applyLang() {
  document.documentElement.lang = currentLang;
  document.getElementById('lang-label').textContent = currentLang === 'zh-TW' ? 'EN' : '中文';

  // Text nodes
  document.querySelectorAll('[data-i18n]').forEach(el => {
    el.textContent = t(el.dataset.i18n);
  });

  // Placeholders
  document.querySelectorAll('[data-i18n-ph]').forEach(el => {
    el.placeholder = t(el.dataset.i18nPh);
  });

  // Suggestion chip prompts (lang-aware)
  document.querySelectorAll('.md-chip[data-prompt-zh]').forEach(chip => {
    chip.dataset.prompt = currentLang === 'zh-TW' ? chip.dataset.promptZh : chip.dataset.promptEn;
  });
}

document.getElementById('lang-toggle').addEventListener('click', () => {
  currentLang = currentLang === 'zh-TW' ? 'en' : 'zh-TW';
  localStorage.setItem('pycti-lang', currentLang);
  applyLang();
});

applyLang();

// ── Theme (light / dark) ──────────────────────────────
function applyTheme(theme) {
  const isLight = theme === 'light';
  document.documentElement.setAttribute('data-theme', isLight ? 'light' : 'dark');
  const icon = document.querySelector('#theme-toggle .material-symbols-outlined');
  if (icon) icon.textContent = isLight ? 'light_mode' : 'dark_mode';
  // swap highlight.js stylesheet to match
  const hl = document.querySelector('link[href*="highlight.js"]');
  if (hl) hl.href = isLight
    ? 'https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/styles/atom-one-light.min.css'
    : 'https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/styles/atom-one-dark.min.css';
  // resize any live ECharts graph so it repaints on the new bg
  try { if (_graphChart) _graphChart.resize(); } catch (e) {}
}

let currentTheme = localStorage.getItem('pycti-theme') || 'dark';
applyTheme(currentTheme);

document.getElementById('theme-toggle').addEventListener('click', () => {
  currentTheme = currentTheme === 'light' ? 'dark' : 'light';
  localStorage.setItem('pycti-theme', currentTheme);
  applyTheme(currentTheme);
});

// ── Command palette (⌘K / Ctrl+K) ─────────────────────
const CMDK_NAV = [
  { tab: 'dashboard', icon: 'dashboard',       key: 'nav_dashboard' },
  { tab: 'regional',  icon: 'public',          key: 'nav_regional' },
  { tab: 'pivot',     icon: 'radar',           key: 'nav_pivot' },
  { tab: 'alert',     icon: 'security',        key: 'nav_alert' },
  { tab: 'score',     icon: 'crisis_alert',    key: 'nav_score' },
  { tab: 'graph',     icon: 'hub',             key: 'nav_graph' },
  { tab: 'ask',       icon: 'chat',            key: 'nav_ask' },
  { tab: 'actor',     icon: 'manage_accounts', key: 'nav_actor' },
  { tab: 'timeline',  icon: 'timeline',        key: 'nav_timeline' },
  { tab: 'compare',   icon: 'compare_arrows',  key: 'nav_compare' },
  { tab: 'attck',     icon: 'shield',          key: 'nav_attck' },
  { tab: 'hunt',      icon: 'saved_search',    key: 'nav_hunt' },
  { tab: 'search',    icon: 'search',          key: 'nav_search' },
  { tab: 'logs',      icon: 'history',         key: 'nav_logs' },
];
const CMDK_IOC_RE = /^(\d{1,3}(\.\d{1,3}){3}|[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|https?:\/\/\S+|([a-z0-9-]+\.)+[a-z]{2,})$/i;

let _cmdkItems = [];
let _cmdkActive = 0;

function openCmdk() {
  const ov = $('cmdk');
  ov.classList.remove('hidden');
  const inp = $('cmdk-input');
  inp.value = '';
  buildCmdk('');
  setTimeout(() => inp.focus(), 0);
}
function closeCmdk() { $('cmdk').classList.add('hidden'); }

function buildCmdk(q) {
  const query = q.trim().toLowerCase();
  const nav = CMDK_NAV
    .map(it => ({ ...it, label: t(it.key) }))
    .filter(it => !query || it.label.toLowerCase().includes(query) || it.tab.includes(query));

  const actions = [];
  const raw = q.trim();
  if (raw) {
    if (CMDK_IOC_RE.test(raw)) {
      actions.push({ icon: 'radar', label: `${t('cmdk_pivot_this')}`, sub: raw, run: () => { switchTab('pivot'); $('pivot-ioc').value = raw; $('btn-pivot').click(); } });
    }
    actions.push({ icon: 'manage_accounts', label: `${t('cmdk_actor_this')}`, sub: raw, run: () => { switchTab('actor'); $('actor-name').value = raw; $('btn-actor').click(); } });
    actions.push({ icon: 'timeline', label: `${t('cmdk_timeline_this')}`, sub: raw, run: () => { switchTab('timeline'); $('timeline-name').value = raw; $('btn-timeline').click(); } });
  }

  _cmdkItems = [];
  let html = '';
  if (nav.length) {
    html += `<div class="cmdk-group-label">${t('cmdk_nav')}</div>`;
    nav.forEach(it => {
      const idx = _cmdkItems.length;
      _cmdkItems.push({ run: () => switchTab(it.tab) });
      html += `<div class="cmdk-item" data-idx="${idx}"><span class="material-symbols-outlined">${it.icon}</span>${escHtml(it.label)}</div>`;
    });
  }
  if (actions.length) {
    html += `<div class="cmdk-group-label">${t('cmdk_actions')}</div>`;
    actions.forEach(a => {
      const idx = _cmdkItems.length;
      _cmdkItems.push({ run: a.run });
      html += `<div class="cmdk-item" data-idx="${idx}"><span class="material-symbols-outlined">${a.icon}</span>${escHtml(a.label)}<span class="cmdk-sub">${escHtml(a.sub || '')}</span></div>`;
    });
  }
  if (!_cmdkItems.length) html = `<div class="cmdk-empty">${t('cmdk_empty')}</div>`;

  const list = $('cmdk-list');
  list.innerHTML = html;
  _cmdkActive = 0;
  highlightCmdk();
  list.querySelectorAll('.cmdk-item').forEach(el => {
    el.addEventListener('click', () => runCmdk(parseInt(el.dataset.idx, 10)));
    el.addEventListener('mousemove', () => { _cmdkActive = parseInt(el.dataset.idx, 10); highlightCmdk(); });
  });
}

function highlightCmdk() {
  document.querySelectorAll('#cmdk-list .cmdk-item').forEach(el => {
    const on = parseInt(el.dataset.idx, 10) === _cmdkActive;
    el.classList.toggle('active', on);
    if (on) el.scrollIntoView({ block: 'nearest' });
  });
}

function runCmdk(idx) {
  const item = _cmdkItems[idx];
  closeCmdk();
  if (item) item.run();
}

document.addEventListener('keydown', e => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    const ov = $('cmdk');
    ov.classList.contains('hidden') ? openCmdk() : closeCmdk();
    return;
  }
  if ($('cmdk').classList.contains('hidden')) return;
  if (e.key === 'Escape') { e.preventDefault(); closeCmdk(); }
  else if (e.key === 'ArrowDown') { e.preventDefault(); _cmdkActive = Math.min(_cmdkActive + 1, _cmdkItems.length - 1); highlightCmdk(); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); _cmdkActive = Math.max(_cmdkActive - 1, 0); highlightCmdk(); }
  else if (e.key === 'Enter') { e.preventDefault(); runCmdk(_cmdkActive); }
});
$('cmdk-input').addEventListener('input', e => buildCmdk(e.target.value));
$('cmdk').addEventListener('click', e => { if (e.target.id === 'cmdk') closeCmdk(); });

// ── marked config (v12 API) ───────────────────────────
marked.use({
  breaks: true,
  gfm: true,
  renderer: {
    code(token) {
      const text = (typeof token === 'object' ? token.text : token) || '';
      const lang = (typeof token === 'object' ? token.lang : '') || '';
      const escaped = text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
      const cls = lang ? ` class="language-${lang}"` : '';
      return `<pre><code${cls}>${escaped}</code></pre>`;
    },
  },
});

function highlightAll(el) {
  el.querySelectorAll('pre code').forEach(block => hljs.highlightElement(block));
}

// ── Helpers ───────────────────────────────────────────
const loading = $('loading');
const toast   = $('toast');
let toastTimer = null;

function showLoading() { loading.classList.remove('hidden'); }
function hideLoading()  { loading.classList.add('hidden'); }

function showToast(msg, isError = false) {
  toast.textContent = msg;
  toast.className = 'toast' + (isError ? ' error' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.add('hidden'), 3500);
}

function escHtml(s) {
  return String(s || '')
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

async function apiFetch(url, opts = {}, timeoutMs = 180_000) {
  showLoading();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...opts, signal: controller.signal });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || data.message || `HTTP ${res.status}`);
    return data;
  } catch (err) {
    const msg = err.name === 'AbortError'
      ? (currentLang === 'zh-TW' ? '請求逾時，LLM 回應太慢' : 'Request timed out')
      : err.message;
    showToast(`Error: ${msg}`, true);
    throw err;
  } finally {
    clearTimeout(timer);
    hideLoading();
  }
}

function emptyState(icon, text) {
  return `<div class="empty-state">
    <span class="material-symbols-outlined">${icon}</span>
    <p>${escHtml(text)}</p>
  </div>`;
}

// ── Tab switching ─────────────────────────────────────
document.querySelectorAll('.rail-item, .bnav-item').forEach(item =>
  item.addEventListener('click', () => switchTab(item.dataset.tab)));

// ── Textarea auto-resize ──────────────────────────────
const qEl = $('question');
qEl.addEventListener('input', () => {
  qEl.style.height = 'auto';
  qEl.style.height = Math.min(qEl.scrollHeight, 180) + 'px';
});
qEl.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); $('btn-ask').click(); }
});

document.querySelectorAll('.md-chip').forEach(chip => {
  chip.addEventListener('click', () => {
    qEl.value = chip.dataset.prompt;
    qEl.dispatchEvent(new Event('input'));
    qEl.focus();
  });
});

// ── Chat ──────────────────────────────────────────────
const chatMessages  = $('chat-messages');
const welcomeScreen = document.querySelector('.welcome-screen');
let   msgsWrapper   = null;

function getMsgsWrapper() {
  if (!msgsWrapper) {
    msgsWrapper = document.createElement('div');
    msgsWrapper.className = 'msgs-wrapper';
    chatMessages.appendChild(msgsWrapper);
  }
  return msgsWrapper;
}

function scrollBottom() { chatMessages.scrollTop = chatMessages.scrollHeight; }

function appendUserMsg(text) {
  const row = document.createElement('div');
  row.className = 'msg-row user';
  row.innerHTML = `<div class="bubble">${escHtml(text)}</div>`;
  getMsgsWrapper().appendChild(row);
  scrollBottom();
}

function appendThinking() {
  const row = document.createElement('div');
  row.className = 'msg-row assistant';
  row.innerHTML = `
    <div class="ai-avatar"><span class="material-symbols-outlined">smart_toy</span></div>
    <div class="content"><div class="thinking"><span></span><span></span><span></span></div></div>`;
  getMsgsWrapper().appendChild(row);
  scrollBottom();
  return row;
}

function fillAnswer(row, data) {
  const sources = (data.sources || []).filter(s => s.name).map(s => `
    <span class="source-chip">
      <span class="source-type">${escHtml(s.type || '')}</span>
      ${escHtml(s.name)}
    </span>`).join('');
  const sourcesHtml = sources
    ? `<div class="sources-block"><div class="sources-label">${t('sources_label')}</div>${sources}</div>` : '';

  const contentEl = row.querySelector('.content');
  contentEl.innerHTML =
    `<div class="md-body">${marked.parse(data.answer || t('no_answer'))}</div>${sourcesHtml}`;
  highlightAll(contentEl);
  scrollBottom();
}

$('btn-ask').addEventListener('click', async () => {
  const q = qEl.value.trim();
  if (!q) return;
  if (welcomeScreen) welcomeScreen.style.display = 'none';
  qEl.value = ''; qEl.style.height = 'auto';
  appendUserMsg(q);
  const thinking = appendThinking();
  try {
    const data = await apiFetch('/api/ask', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: q, lang: currentLang }),
    });
    fillAnswer(thinking, data);
  } catch {
    thinking.querySelector('.content').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_llm')}</div>`;
  }
});

// ── IOC Pivot ─────────────────────────────────────────
$('btn-pivot').addEventListener('click', async () => {
  const raw = $('pivot-ioc').value.trim();
  if (!raw) return;
  const iocs = raw.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  try {
    if (iocs.length === 1) {
      const data = await apiFetch(`/api/pivot?ioc=${encodeURIComponent(iocs[0])}`);
      $('pivot-result').innerHTML = renderPivot(data);
      bindPivotButtons(data);
    } else {
      const data = await apiFetch('/api/pivot/bulk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ iocs }),
      });
      $('pivot-result').innerHTML = renderBulkPivot(data.results || []);
    }
  } catch {
    $('pivot-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_pivot')}</div>`;
  }
});

function renderPivot(d, compact = false) {
  const typeBadge  = `<span class="chip-badge chip-blue">${escHtml(d.type)}</span>`;
  const foundBadge = d.found
    ? `<span class="chip-badge chip-green">${t('found')}</span>`
    : `<span class="chip-badge chip-red">${t('not_found')}</span>`;

  const labelBadges = (d.labels || []).filter(Boolean).slice(0, 8)
    .map(l => `<span class="chip-badge chip-grey">${escHtml(l)}</span>`).join(' ');

  const header = `
    <div class="ioc-header">
      <span class="ioc-value">${escHtml(d.ioc)}</span>
      ${typeBadge}${foundBadge}
      ${labelBadges}
    </div>`;

  if (!d.found) return header + emptyState('search_off', t('no_records'));

  const hasRelations = (d.threat_actors || []).length + (d.malware || []).length +
    (d.campaigns || []).length + (d.related_iocs || []).length > 0;

  const actionRow = compact ? '' : `
    <div class="actor-actions" style="margin-top:.5rem;margin-bottom:.25rem">
      <button id="pivot-btn-summary" class="btn-tonal btn-ai">
        <span class="material-symbols-outlined" style="font-size:18px">auto_awesome</span>
        ${t('pivot_ai_btn')}
      </button>
      <button id="pivot-btn-hunt" class="btn-tonal btn-hunt">
        <span class="material-symbols-outlined" style="font-size:18px">saved_search</span>
        ${t('pivot_hunt_btn')}
      </button>
      ${hasRelations ? `<button id="pivot-btn-graph" class="btn-tonal btn-graph">
        <span class="material-symbols-outlined" style="font-size:18px">account_tree</span>
        <span id="pivot-graph-btn-label">${t('pivot_graph_btn')}</span>
      </button>` : ''}
    </div>
    <div class="summary-card hidden" id="pivot-summary-card">
      <div id="pivot-summary-box"></div>
    </div>
    ${hasRelations ? `
    <div id="pivot-graph-section" style="display:none">
      <div class="graph-legend">
        <span class="legend-dot" style="--dot-color:#1a73e8">IOC</span>
        <span class="legend-dot" style="--dot-color:#d93025">威脅行為者</span>
        <span class="legend-dot" style="--dot-color:#f29900">惡意程式</span>
        <span class="legend-dot" style="--dot-color:#9334e6">攻擊行動</span>
        <span class="legend-dot" style="--dot-color:#5f6368">相關 IOC</span>
      </div>
      <div class="pivot-graph-wrap" id="pivot-graph"></div>
    </div>` : ''}`;

  const defs = [
    { key: 'threat_actors', icon: 'gavel',      tk: 'sec_threat_actors' },
    { key: 'malware',       icon: 'bug_report',  tk: 'sec_malware' },
    { key: 'campaigns',     icon: 'flag',        tk: 'sec_campaigns' },
    { key: 'reports',       icon: 'article',     tk: 'sec_reports' },
    { key: 'related_iocs',  icon: 'link',        tk: 'sec_related_iocs' },
  ];

  const sections = defs.map(def => {
    const items = d[def.key] || [];
    if (!items.length) return '';
    const chips = items.map(item => `
      <span class="entity-chip">
        <span class="etype">${escHtml(item.type)}</span>
        ${escHtml(item.name)}
      </span>`).join('');
    return `
      <div class="section-header">
        <span class="material-symbols-outlined">${def.icon}</span>
        ${t(def.tk)}
        <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${items.length}</span>
      </div>
      <div class="entity-wrap">${chips}</div>`;
  }).join('');

  return header + actionRow + (sections || emptyState('device_hub', t('found_no_links')));
}

function renderBulkPivot(results) {
  if (!results.length) return emptyState('search_off', t('no_results'));
  return `<div>${results.map(d => `<div class="bulk-pivot-item">${renderPivot(d, true)}</div>`).join('')}</div>`;
}

function bindPivotButtons(d) {
  const btnSummary = $('pivot-btn-summary');
  if (btnSummary) {
    const origHTML = btnSummary.innerHTML;
    btnSummary.addEventListener('click', async () => {
      const box = $('pivot-summary-box');
      $('pivot-summary-card').classList.remove('hidden');
      btnSummary.disabled = true;
      btnSummary.innerHTML = `<span class="material-symbols-outlined spin" style="font-size:18px">progress_activity</span> ${t('pivot_analyzing')}`;
      box.innerHTML = `<div class="thinking"><span></span><span></span><span></span></div>`;
      try {
        const res = await apiFetch('/api/pivot/summary', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pivot: d, lang: currentLang }),
        });
        box.innerHTML = `<div class="md-body">${marked.parse(res.summary || '')}</div>`;
        highlightAll(box);
        btnSummary.style.display = 'none';
      } catch {
        box.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_llm')}</div>`;
        btnSummary.innerHTML = origHTML;
        btnSummary.disabled = false;
      }
    });
  }

  const btnHunt = $('pivot-btn-hunt');
  if (btnHunt) {
    btnHunt.addEventListener('click', () => {
      const allIocs = [d.ioc, ...(d.related_iocs || []).slice(0, 9).map(e => e.name)];
      const actors    = (d.threat_actors || []).slice(0, 5).map(e => e.name).join(', ');
      const campaigns = (d.campaigns || []).slice(0, 3).map(e => e.name).join(', ');
      const malware   = (d.malware || []).slice(0, 5).map(e => e.name).join(', ');
      const ctxParts  = [
        actors    && `Actors: ${actors}`,
        campaigns && `Campaigns: ${campaigns}`,
        malware   && `Malware: ${malware}`,
      ].filter(Boolean);
      $('hunt-iocs').value    = allIocs.join('\n');
      $('hunt-context').value = ctxParts.join(' | ');
      switchTab('hunt');
    });
  }

  const btnGraph = $('pivot-btn-graph');
  if (btnGraph) {
    let graphRendered = false;
    btnGraph.addEventListener('click', () => {
      const section = $('pivot-graph-section');
      const open = section.style.display !== 'none';
      section.style.display = open ? 'none' : 'block';
      $('pivot-graph-btn-label').textContent = open ? t('pivot_graph_btn') : t('pivot_graph_hide');
      if (!open && !graphRendered) {
        renderCytoscapeGraph('pivot-graph', d);
        graphRendered = true;
      }
    });
  }
}

function renderCytoscapeGraph(containerId, pivotData) {
  const ecNodes = [];
  const ecEdges = [];
  const centerId = `c_${pivotData.ioc}`;
  const label = (pivotData.ioc || '').substring(0, 26);
  ecNodes.push({
    id: centerId, name: label,
    symbolSize: 52,
    category: GRAPH_TYPE_IDX['ioc'],
    itemStyle: { color: GRAPH_COLORS.ioc, borderColor: '#fff', borderWidth: 2, shadowBlur: 20, shadowColor: 'rgba(0,212,255,0.6)' },
    label: { show: true, fontWeight: 'bold', fontSize: 11 },
    value: { fullName: pivotData.ioc, type: 'ioc' },
  });

  const typeMap = [
    { key: 'threat_actors', type: 'actor' },
    { key: 'malware',       type: 'malware' },
    { key: 'campaigns',     type: 'campaign' },
    { key: 'related_iocs',  type: 'related' },
  ];
  typeMap.forEach(({ key, type }) => {
    (pivotData[key] || []).slice(0, 12).forEach((item, i) => {
      const nid = `${type}_${i}`;
      const nm = (item.name || '').substring(0, 24);
      ecNodes.push({
        id: nid, name: nm,
        symbolSize: 30,
        category: GRAPH_TYPE_IDX[type] ?? 8,
        itemStyle: { color: GRAPH_COLORS[type] || GRAPH_COLORS.other, shadowBlur: 8, shadowColor: (GRAPH_COLORS[type] || '#5c7a9e') + '55' },
        label: { show: true, fontSize: 9 },
        value: { fullName: item.name || nm, type },
      });
      ecEdges.push({ source: centerId, target: nid, lineStyle: { color: GRAPH_COLORS[type] || GRAPH_COLORS.other, opacity: 0.45, width: 1 } });
    });
  });

  renderEChartsGraph(containerId, { nodes: ecNodes, edges: ecEdges, _pivot: true }, true);
}

// ── Graph RAG ─────────────────────────────────────────
const GRAPH_COLORS = {
  actor:         '#f87171',
  malware:       '#fbbf24',
  campaign:      '#a855f7',
  indicator:     '#00d4ff',
  ttp:           '#f97316',
  report:        '#00ff88',
  identity:      '#67e8f9',
  vulnerability: '#ef4444',
  other:         '#5c7a9e',
  ioc:           '#00d4ff',
  related:       '#5c7a9e',
};

const GRAPH_CATEGORIES = [
  { name: 'Actor',         itemStyle: { color: '#f87171' } },
  { name: 'Malware/Tool',  itemStyle: { color: '#fbbf24' } },
  { name: 'Campaign',      itemStyle: { color: '#a855f7' } },
  { name: 'Indicator',     itemStyle: { color: '#00d4ff' } },
  { name: 'TTP',           itemStyle: { color: '#f97316' } },
  { name: 'Report',        itemStyle: { color: '#00ff88' } },
  { name: 'Identity',      itemStyle: { color: '#67e8f9' } },
  { name: 'Vulnerability', itemStyle: { color: '#ef4444' } },
  { name: 'Other',         itemStyle: { color: '#5c7a9e' } },
];
const GRAPH_TYPE_IDX = { actor:0, malware:1, campaign:2, indicator:3, ttp:4, report:5, identity:6, vulnerability:7, other:8, ioc:3, related:8 };

let _graphChart = null;  // ECharts instance for graph RAG
let _graphData = null;

$('graph-seed').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-graph').click(); });

$('btn-graph').addEventListener('click', async () => {
  const seed = $('graph-seed').value.trim();
  if (!seed) return;
  const depth = parseInt($('graph-depth').value, 10);
  const resultEl = $('graph-result');

  resultEl.innerHTML = `<div class="empty-state">
    <div class="thinking"><span></span><span></span><span></span></div>
    <p style="margin-top:.75rem;font-size:.85rem;color:var(--md-on-surface-2)">${t('graph_building')}</p>
  </div>`;

  if (_graphChart) { try { _graphChart.dispose(); } catch(e) {} _graphChart = null; }
  _graphData = null;

  try {
    const data = await apiFetch('/api/graph', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: seed, depth }),
    }, 120_000);

    if (!data.found) {
      resultEl.innerHTML = emptyState('search_off', t('graph_not_found'));
      return;
    }
    if (!data.nodes || data.nodes.length === 0) {
      resultEl.innerHTML = emptyState('device_hub', t('graph_empty'));
      return;
    }

    _graphData = data;
    resultEl.innerHTML = renderGraphShell(data);
    renderEChartsGraph('graph-cy', data, false);
    bindGraphButtons();
  } catch {
    resultEl.innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_graph')}</div>`;
  }
});

function renderGraphShell(data) {
  const legendItems = [
    ['actor',       'graph_legend_actor'],
    ['malware',     'graph_legend_malware'],
    ['campaign',    'graph_legend_campaign'],
    ['indicator',   'graph_legend_indicator'],
    ['ttp',         'graph_legend_ttp'],
    ['report',      'graph_legend_report'],
    ['identity',    'graph_legend_identity'],
    ['vulnerability','graph_legend_vuln'],
  ].map(([type, tk]) => {
    const hasNodes = data.nodes.some(n => n.type === type);
    if (!hasNodes) return '';
    return `<span class="legend-dot" style="--dot-color:${GRAPH_COLORS[type]}">${t(tk)}</span>`;
  }).join('');

  return `
    <div style="padding:1rem 1.5rem 0">
      <div class="graph-stats-row">
        <span class="chip-badge chip-blue">${data.node_count} ${t('graph_nodes')}</span>
        <span class="chip-badge chip-grey">${data.edge_count} ${t('graph_edges')}</span>
        <button id="graph-btn-ai" class="btn-tonal btn-ai" style="margin-left:.5rem">
          <span class="material-symbols-outlined" style="font-size:18px">auto_awesome</span>
          ${t('graph_ai_btn')}
        </button>
      </div>
      <div class="graph-legend" style="margin-top:.5rem">${legendItems}</div>
    </div>
    <div id="graph-cy" class="graph-cy-container"></div>
    <div id="graph-node-panel" class="graph-node-panel hidden"></div>
    <div class="summary-card hidden" id="graph-summary-card">
      <div id="graph-summary-box"></div>
    </div>`;
}

function renderEChartsGraph(containerId, data, isPivot) {
  const container = document.getElementById(containerId);
  if (!container || typeof echarts === 'undefined') return;

  // dispose previous instance on same container
  const prev = echarts.getInstanceByDom(container);
  if (prev) prev.dispose();

  const chart = echarts.init(container, null, { renderer: 'canvas', locale: 'EN' });
  if (!isPivot) _graphChart = chart;

  let ecNodes, ecEdges;

  if (isPivot) {
    // data already pre-built by renderCytoscapeGraph
    ecNodes = data.nodes;
    ecEdges = data.edges;
  } else {
    // convert from graph RAG format
    ecNodes = data.nodes.map(n => {
      const size = n.hop === 0 ? 54 : n.hop === 1 ? 38 : 28;
      const col = GRAPH_COLORS[n.type] || GRAPH_COLORS.other;
      const glow = n.hop === 0 ? 28 : 10;
      return {
        id: n.id,
        name: n.name.length > 24 ? n.name.slice(0, 22) + '…' : n.name,
        symbolSize: size,
        category: GRAPH_TYPE_IDX[n.type] ?? 8,
        itemStyle: {
          color: col,
          borderColor: n.hop === 0 ? '#fff' : col + 'aa',
          borderWidth: n.hop === 0 ? 2 : 1,
          shadowBlur: glow,
          shadowColor: col + '88',
        },
        label: { show: true, fontSize: n.hop === 0 ? 11 : 9, fontWeight: n.hop === 0 ? 'bold' : 'normal' },
        value: { fullName: n.name, type: n.type, entity_type: n.entity_type, hop: n.hop },
      };
    });
    ecEdges = data.edges.map(e => ({
      source: e.source,
      target: e.target,
      label: { formatter: e.label || '', show: false },
      lineStyle: { opacity: 0.5, width: 1.2 },
    }));
  }

  const option = {
    backgroundColor: 'transparent',
    animationDuration: 800,
    animationEasingUpdate: 'quinticInOut',
    tooltip: {
      show: true,
      backgroundColor: 'rgba(9,14,28,0.92)',
      borderColor: 'rgba(0,212,255,0.2)',
      borderWidth: 1,
      padding: [8, 12],
      textStyle: { color: '#c8d6f0', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' },
      formatter: params => {
        if (params.dataType === 'node') {
          const v = params.data.value || {};
          const type = v.type || params.data.category;
          const color = GRAPH_COLORS[type] || GRAPH_COLORS.other;
          return `<div style="font-weight:600;color:${color};margin-bottom:3px">${escHtml(v.fullName || params.data.name)}</div>` +
                 `<div style="color:#5c7a9e;font-size:10px">${escHtml(v.entity_type || type || '')}` +
                 (v.hop !== undefined ? ` · Hop ${v.hop}` : '') + `</div>`;
        }
        if (params.dataType === 'edge') {
          return `<span style="color:#5c7a9e;font-size:10px">${escHtml(params.data.label?.formatter || 'relates-to')}</span>`;
        }
        return '';
      },
    },
    legend: [{
      show: !isPivot,
      data: GRAPH_CATEGORIES.map(c => c.name),
      textStyle: { color: '#5c7a9e', fontSize: 9, fontFamily: 'JetBrains Mono, monospace' },
      inactiveColor: '#152035',
      bottom: 8, left: 'center',
      itemWidth: 10, itemHeight: 10,
    }],
    series: [{
      type: 'graph',
      layout: 'force',
      roam: true,
      draggable: true,
      force: {
        repulsion: isPivot ? 160 : 220,
        edgeLength: isPivot ? [80, 140] : [100, 180],
        gravity: isPivot ? 0.15 : 0.08,
        friction: 0.65,
        layoutAnimation: true,
      },
      edgeSymbol: ['none', 'arrow'],
      edgeSymbolSize: [4, 8],
      lineStyle: {
        color: '#1e3a5f',
        curveness: 0.08,
        opacity: 0.55,
        width: 1.2,
      },
      emphasis: {
        focus: 'adjacency',
        lineStyle: { width: 2.5, color: 'rgba(0,212,255,0.8)', opacity: 1 },
        itemStyle: { shadowBlur: 24, shadowColor: 'rgba(0,212,255,0.5)' },
        label: { show: true },
      },
      label: {
        show: true,
        position: 'bottom',
        fontSize: 9,
        color: '#8892a4',
        fontFamily: 'JetBrains Mono, monospace',
        distance: 4,
        overflow: 'truncate',
        width: 80,
      },
      data: ecNodes,
      edges: ecEdges,
      categories: GRAPH_CATEGORIES,
    }],
  };

  chart.setOption(option);

  // resize on container resize
  const ro = new ResizeObserver(() => chart.resize());
  ro.observe(container);

  if (!isPivot) {
    chart.on('click', params => {
      if (params.dataType !== 'node') return;
      const v = params.data.value || {};
      const color = GRAPH_COLORS[v.type] || GRAPH_COLORS.other;
      const panel = $('graph-node-panel');
      panel.classList.remove('hidden');
      panel.innerHTML = `
        <div class="graph-node-panel-header">
          <span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:${color};box-shadow:0 0 6px ${color};flex-shrink:0"></span>
          <strong style="font-family:var(--font-mono)">${escHtml(v.fullName || params.data.name)}</strong>
        </div>
        <div style="margin-top:.4rem;display:flex;gap:.35rem;flex-wrap:wrap">
          <span class="chip-badge chip-grey" style="font-family:var(--font-mono)">${escHtml(v.entity_type || v.type || '')}</span>
          ${v.hop !== undefined ? `<span class="chip-badge chip-blue" style="font-family:var(--font-mono)">Hop ${v.hop}</span>` : ''}
        </div>`;
    });
    chart.getZr().on('click', e => {
      if (!e.target) $('graph-node-panel').classList.add('hidden');
    });
  }

  return chart;
}

function bindGraphButtons() {
  const btnAi = $('graph-btn-ai');
  if (!btnAi) return;
  const origHTML = btnAi.innerHTML;
  btnAi.addEventListener('click', async () => {
    if (!_graphData) return;
    const card = $('graph-summary-card');
    const box  = $('graph-summary-box');
    card.classList.remove('hidden');
    btnAi.disabled = true;
    btnAi.innerHTML = `<span class="material-symbols-outlined spin" style="font-size:18px">progress_activity</span> ${t('graph_analyzing')}`;
    box.innerHTML = `<div class="thinking"><span></span><span></span><span></span></div>`;
    try {
      const res = await apiFetch('/api/graph/summary', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ graph: _graphData, lang: currentLang }),
      }, 180_000);
      box.innerHTML = `<div class="md-body">${marked.parse(res.summary || '')}</div>`;
      highlightAll(box);
      btnAi.style.display = 'none';
    } catch {
      box.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_llm')}</div>`;
      btnAi.innerHTML = origHTML;
      btnAi.disabled = false;
    }
  });
}

// ── Activity Timeline ─────────────────────────────────
const TL_META = {
  actor:    { color: '#00d4ff', icon: 'person', labelKey: 'tl_legend_actor' },
  campaign: { color: '#a855f7', icon: 'flag',   labelKey: 'tl_legend_campaign' },
  report:   { color: '#00ff88', icon: 'article', labelKey: 'tl_legend_report' },
};

async function loadTimeline(name) {
  const resultEl = $('timeline-result');
  if (!resultEl) return;
  resultEl.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div><p style="margin-top:.75rem;font-size:.85rem;color:var(--text-2);font-family:var(--font-mono)">${t('tl_loading')}</p></div>`;
  try {
    const data = await apiFetch(`/api/timeline?name=${encodeURIComponent(name)}`, {}, 120_000);
    if (!data.found) { resultEl.innerHTML = emptyState('search_off', t('tl_not_found')); return; }
    if (!data.events || !data.events.length) { resultEl.innerHTML = emptyState('event_busy', t('tl_empty')); return; }
    resultEl.innerHTML = renderTimeline(data);
    // clickable report events
    resultEl.querySelectorAll('[data-tl-report]').forEach(el => {
      el.addEventListener('click', () => {
        switchTab('actor');
        openReport(el.dataset.tlReport, el.dataset.tlName);
      });
    });
  } catch {
    resultEl.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_timeline')}</div>`;
  }
}

function renderTimeline(data) {
  const span = (data.actor_first_seen && data.actor_last_seen)
    ? `${data.actor_first_seen} → ${data.actor_last_seen}`
    : (data.year_range.length ? data.year_range.join(' → ') : '—');

  const head = `
    <div class="tl-head">
      <div class="tl-head-title">
        <span class="material-symbols-outlined" style="color:#00d4ff;filter:drop-shadow(0 0 6px #00d4ff)">timeline</span>
        <span>${escHtml(data.name)}</span>
        <span class="chip-badge chip-grey">${escHtml(data.entity_type)}</span>
      </div>
      <div class="tl-head-stats">
        <span class="tl-stat"><span class="tl-stat-val">${data.event_count}</span> ${t('tl_events')}</span>
        <span class="tl-stat"><span class="tl-stat-val" style="color:#a855f7">${data.counts.campaign}</span> ${t('tl_campaigns')}</span>
        <span class="tl-stat"><span class="tl-stat-val" style="color:#00ff88">${data.counts.report}</span> ${t('tl_reports')}</span>
        <span class="tl-stat"><span class="tl-stat-label">${t('tl_span')}:</span> ${escHtml(span)}</span>
      </div>
      <div class="tl-legend">
        ${Object.entries(TL_META).map(([k,m]) =>
          `<span class="tl-legend-item"><span class="tl-legend-dot" style="background:${m.color};box-shadow:0 0 6px ${m.color}"></span>${t(m.labelKey)}</span>`
        ).join('')}
      </div>
    </div>`;

  let lastYear = null;
  const rows = data.events.map(ev => {
    const m = TL_META[ev.type] || TL_META.actor;
    const year = ev.date.slice(0, 4);
    const yearMarker = year !== lastYear
      ? `<div class="tl-year-marker">${year}</div>` : '';
    lastYear = year;
    const reportAttrs = ev.type === 'report' && ev.id
      ? ` data-tl-report="${escHtml(ev.id)}" data-tl-name="${escHtml(ev.title)}" style="cursor:pointer"` : '';
    return `
      ${yearMarker}
      <div class="tl-event"${reportAttrs}>
        <div class="tl-event-marker">
          <span class="tl-dot" style="background:${m.color};box-shadow:0 0 8px ${m.color}"></span>
        </div>
        <div class="tl-event-card glass-tile" style="--tl-color:${m.color}">
          <div class="tl-event-top">
            <span class="material-symbols-outlined" style="font-size:15px;color:${m.color}">${m.icon}</span>
            <span class="tl-event-date">${escHtml(ev.date)}</span>
          </div>
          <div class="tl-event-title">${escHtml(ev.title)}</div>
          <div class="tl-event-detail">${escHtml(ev.detail)}</div>
        </div>
      </div>`;
  }).join('');

  return `${head}<div class="tl-rail">${rows}</div>`;
}

// ── Regional / state-nexus threat dashboard ──────────
let _regionalData = null;
let _regFilter = 'all';

const NEXUS_COLOR = { 'China': '#f87171', 'Russia': '#fbbf24', 'North Korea': '#a855f7' };

async function loadRegional() {
  const statsEl = $('regional-stats');
  const resultEl = $('regional-result');
  if (!resultEl) return;
  statsEl.innerHTML = '';
  resultEl.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div><p style="margin-top:.75rem;font-size:.85rem;color:var(--text-2);font-family:var(--font-mono)">${t('reg_loading')}</p></div>`;
  try {
    const data = await apiFetch('/api/regional', {}, 180_000);
    _regionalData = data;
    renderRegionalStats(data.stats);
    renderRegionalGroups();
  } catch {
    resultEl.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_regional')}</div>`;
  }
}

function renderRegionalStats(s) {
  const statsEl = $('regional-stats');
  if (!statsEl) return;
  const cards = [
    { icon: 'public',          label: t('reg_stat_total'),   val: s.total_nexus_groups || 0, color: '#00d4ff' },
    { icon: 'flag',            label: t('reg_stat_tw'),      val: s.targeting_taiwan || 0,   color: '#f87171' },
    { icon: 'account_balance', label: t('reg_stat_gm'),      val: s.targeting_gov_mil || 0,  color: '#fbbf24' },
    { icon: 'article',         label: t('reg_stat_reports'), val: (_regionalData?.taiwan_reports || []).length, color: '#00ff88' },
  ];
  statsEl.innerHTML = cards.map(c => `
    <div class="dash-stat-card" style="--stat-color:${c.color}">
      <span class="material-symbols-outlined dash-stat-icon">${c.icon}</span>
      <div class="dash-stat-val">${c.val}</div>
      <div class="dash-stat-label">${c.label}</div>
    </div>`).join('');
}

function renderRegionalGroups() {
  const resultEl = $('regional-result');
  if (!resultEl || !_regionalData) return;
  let groups = _regionalData.groups || [];

  if (_regFilter === 'taiwan')      groups = groups.filter(g => g.targets_taiwan);
  else if (_regFilter === 'govmil') groups = groups.filter(g => g.targets_gov_mil);
  else if (['China','Russia','North Korea'].includes(_regFilter))
    groups = groups.filter(g => g.nexus === _regFilter);

  const reports = _regionalData.taiwan_reports || [];

  const groupCards = groups.length ? groups.map(g => {
    const col = NEXUS_COLOR[g.nexus] || '#5c7a9e';
    const badges = [];
    if (g.targets_taiwan) badges.push(`<span class="reg-badge reg-badge-tw">${g.flag ? '' : ''}${t('reg_badge_tw')}</span>`);
    if (g.targets_gov_mil) badges.push(`<span class="reg-badge reg-badge-gm">${t('reg_badge_gm')}</span>`);
    const aliasLine = (g.aliases||[]).length
      ? `<div class="reg-card-aliases"><span class="reg-mini-label">${t('reg_aliases')}:</span> ${g.aliases.map(escHtml).join(' · ')}</div>` : '';
    const twTargets = (g.taiwan_targets||[]).length
      ? `<div class="reg-target-line"><span class="material-symbols-outlined" style="font-size:13px;color:#f87171">flag</span>${g.taiwan_targets.map(escHtml).join(', ')}</div>` : '';
    const gmTargets = (g.gov_mil_targets||[]).length
      ? `<div class="reg-target-line"><span class="material-symbols-outlined" style="font-size:13px;color:#fbbf24">account_balance</span>${g.gov_mil_targets.map(escHtml).join(', ')}</div>` : '';
    return `
      <div class="reg-card glass-tile" style="--nexus-color:${col}" data-actor-name="${escHtml(g.name)}">
        <div class="reg-card-top">
          <span class="reg-flag">${g.flag}</span>
          <div class="reg-card-name-wrap">
            <div class="reg-card-name">${escHtml(g.name)}</div>
            <div class="reg-card-nexus" style="color:${col}">${escHtml(g.nexus)} · ${escHtml(g.entity_type)}</div>
          </div>
          <div class="reg-badges">${badges.join('')}</div>
        </div>
        ${aliasLine}
        ${twTargets}
        ${gmTargets}
        <div class="reg-card-foot">
          <span class="chip-badge chip-grey">${g.target_count} ${t('reg_targets')}</span>
          ${(g.labels||[]).slice(0,3).map(l=>`<span class="chip-badge chip-blue">${escHtml(l)}</span>`).join('')}
        </div>
      </div>`;
  }).join('') : `<p class="reg-no-match">${t('reg_no_match')}</p>`;

  const reportsBlock = reports.length ? `
    <div class="reg-reports-section">
      <div class="section-header"><span class="material-symbols-outlined">article</span>${t('reg_tw_reports')}</div>
      ${reports.map(r => `
        <div class="report-card" data-report-id="${escHtml(r.id)}" data-report-name="${escHtml(r.name)}">
          <div class="report-title">${escHtml(r.name)}</div>
          <div class="report-meta">${escHtml(r.published || '—')}</div>
          ${r.description ? `<div class="report-desc">${escHtml(r.description)}</div>` : ''}
        </div>`).join('')}
    </div>` : '';

  resultEl.innerHTML = `<div class="reg-grid">${groupCards}</div>${reportsBlock}`;

  // click group card → open actor profile
  resultEl.querySelectorAll('.reg-card[data-actor-name]').forEach(card => {
    card.addEventListener('click', () => {
      switchTab('actor');
      openActorFromList(card.dataset.actorName);
    });
  });
  // click report → open report detail
  resultEl.querySelectorAll('[data-report-id]').forEach(card => {
    card.addEventListener('click', () => {
      switchTab('actor');
      openReport(card.dataset.reportId, card.dataset.reportName);
    });
  });
}

// ── MITRE ATT&CK / CAR knowledge base ─────────────────
let _mitreMode = 'matrix';
let _matrixData = null;
let _matrixSearchTimer = null;

function setMitreMode(mode) {
  _mitreMode = mode;
  document.querySelectorAll('.mitre-mode-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.mmode === mode));
  const searchPane = $('mitre-search-pane');
  const askPane    = $('mitre-ask-pane');
  searchPane.classList.toggle('hidden', mode === 'ask');
  askPane.classList.toggle('hidden', mode !== 'ask');

  const isMatrix = mode === 'matrix';
  const isCar    = mode === 'car';
  $('mitre-platform').style.display  = isMatrix ? '' : 'none';
  $('mitre-tactic').style.display    = isCar    ? '' : 'none';
  $('btn-mitre-search').style.display = isCar   ? '' : 'none';

  if (isMatrix) loadMitreMatrix();
}

async function loadMitreStats() {
  try {
    const s = await apiFetch('/api/mitre/stats', {}, 30000);
    const meta = s.meta || {};
    const upd = meta.attack_updated ? fmtTs(meta.attack_updated).slice(0, 10) : '—';
    $('mitre-stats').innerHTML = `
      <div class="mitre-stat"><span class="mitre-stat-val">${(s.techniques||0).toLocaleString()}</span> ${t('mitre_techniques')}</div>
      <div class="mitre-stat"><span class="mitre-stat-val">${(s.car||0).toLocaleString()}</span> ${t('mitre_car_analytics')}</div>
      <div class="mitre-stat-upd">${t('mitre_updated')}: ${upd}</div>`;
    if (!s.techniques && !s.car && _mitreMode === 'matrix') {
      $('mitre-result').innerHTML = emptyState('menu_book', t('mitre_empty_kb'));
    }
  } catch { /* ignore */ }
}

// ── Navigator Matrix ────────────────────────────────────
async function loadMitreMatrix() {
  const resultEl = $('mitre-result');
  if (_matrixData) { renderMatrix(); return; }
  resultEl.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div><p style="margin-top:.75rem;font-size:.85rem;color:var(--text-2);font-family:var(--font-mono)">${t('mitre_loading_matrix')}</p></div>`;
  try {
    _matrixData = await apiFetch('/api/mitre/matrix', {}, 60000);
    renderMatrix();
  } catch {
    resultEl.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_mitre')}</div>`;
  }
}

function renderMatrix() {
  const resultEl = $('mitre-result');
  const q    = ($('mitre-q').value || '').toLowerCase().trim();
  const plat = ($('mitre-platform').value || '').toLowerCase();
  const { tactics, techniques } = _matrixData;

  let html = '<div class="nav-matrix-wrap"><div class="nav-matrix">';
  for (const tac of tactics) {
    const cells = techniques[tac.id] || [];
    const visibleCells = cells.map(tech => renderMatrixCell(tech, q, plat)).filter(Boolean);
    if (!visibleCells.length) continue;
    html += `<div class="nav-tactic-col">`;
    html += `<div class="nav-tactic-hdr" title="${escHtml(tac.name)}">${escHtml(tac.name)}</div>`;
    html += visibleCells.join('');
    html += `</div>`;
  }
  html += '</div></div>';
  resultEl.innerHTML = html;

  resultEl.querySelectorAll('.nav-tech-cell[data-id]').forEach(cell => {
    cell.addEventListener('click', e => {
      const id = cell.dataset.id;
      if (cell.dataset.hasSubs === '1' && !e.shiftKey) {
        const sg = cell.nextElementSibling;
        if (sg && sg.classList.contains('nav-sub-group')) {
          sg.classList.toggle('open');
          cell.classList.toggle('subs-open');
        }
      }
      resultEl.querySelectorAll('.nav-tech-cell.nav-selected').forEach(c => c.classList.remove('nav-selected'));
      cell.classList.add('nav-selected');
      showTechDetail(id);
    });
  });
}

function renderMatrixCell(tech, q, plat) {
  if (plat && !tech.p.some(p => p.toLowerCase().includes(plat))) return '';
  const id = tech.id, name = tech.name, procs = tech.procs || 0;
  const hasSubs = tech.subs && tech.subs.length > 0;
  const matchesSelf = !q || id.toLowerCase().includes(q) || name.toLowerCase().includes(q);
  const matchesSubs = hasSubs && tech.subs.some(s =>
    s.id.toLowerCase().includes(q) || s.name.toLowerCase().includes(q));
  const matches = matchesSelf || matchesSubs;
  const dimCls   = q && !matches ? ' nav-dim' : '';
  const matchCls = q && matchesSelf ? ' nav-match' : '';
  const subsCls  = hasSubs ? ' nav-has-subs' : '';
  const alpha    = (0.1 + Math.min(procs / 10, 1) * 0.5).toFixed(2);
  const styleProp = procs > 0 ? ` style="background:rgba(var(--accent-rgb),${alpha})"` : '';
  let html = `<div class="nav-tech-cell${dimCls}${matchCls}${subsCls}" data-id="${escHtml(id)}" data-has-subs="${hasSubs ? '1' : '0'}" data-procs="${procs}"${styleProp}>
    <span class="nav-cell-id">${escHtml(id)}</span>
    <span class="nav-cell-name">${escHtml(name)}</span>
  </div>`;
  if (hasSubs) {
    const autoOpen = q && matchesSubs ? ' open' : '';
    const subItems = tech.subs.map(s => renderMatrixCell(s, q, plat)).filter(Boolean);
    if (subItems.length) {
      html += `<div class="nav-sub-group${autoOpen}">${subItems.join('')}</div>`;
    }
  }
  return html;
}

function closeTechDetail() {
  $('nav-detail-drawer').classList.remove('open');
}

async function showTechDetail(mitreId) {
  const drawer  = $('nav-detail-drawer');
  const content = $('nav-detail-content');
  const hdrId   = $('nav-detail-hdr-id');
  hdrId.textContent = mitreId;
  drawer.classList.add('open');
  content.innerHTML = `<div style="display:flex;justify-content:center;padding:2rem 0"><div class="thinking"><span></span><span></span><span></span></div></div>`;
  try {
    const d = await apiFetch(`/api/mitre/attack/${encodeURIComponent(mitreId)}`, {}, 15000);
    if (!d || d.found === false) { content.innerHTML = `<p style="color:var(--text-2);padding:.5rem 0">Not found.</p>`; return; }

    const tacChips = (d.tactics || []).map(x => `<span class="chip-badge chip-blue">${escHtml(x)}</span>`).join('');
    const plats    = (d.platforms || []).join(', ');

    const mkSection = (label, items, renderFn) => !items.length ? '' : `
      <div class="nav-detail-section">
        <div class="nav-detail-sec-label">${label} <span class="nav-detail-sec-count">${items.length}</span></div>
        ${items.map(renderFn).join('')}
      </div>`;

    const detRefsHtml = mkSection(t('mitre_detection_refs'), d.detection_refs || [], dr => `
      <div class="nav-detail-sec-item">
        <span class="nav-detail-badge nav-detail-badge-ds">${escHtml(dr.data_source ? dr.data_source + ': ' + dr.component : dr.component)}</span>
        ${dr.description ? `<p class="nav-detail-item-desc">${escHtml(dr.description.slice(0,300))}</p>` : ''}
      </div>`);

    const mitsHtml = mkSection(t('mitre_mitigations'), d.mitigations || [], m => `
      <div class="nav-detail-sec-item">
        ${m.id ? `<span class="nav-detail-badge">${escHtml(m.id)}</span>` : ''}
        <span class="nav-detail-item-name">${escHtml(m.name)}</span>
        ${m.description ? `<p class="nav-detail-item-desc">${escHtml(m.description.slice(0,350))}</p>` : ''}
      </div>`);

    const procsAll  = d.procedures || [];
    const procsHtml = !procsAll.length ? '' : `
      <div class="nav-detail-section">
        <div class="nav-detail-sec-label">${t('mitre_procedures')} <span class="nav-detail-sec-count">${procsAll.length}</span></div>
        ${procsAll.map(p => `
          <div class="nav-detail-sec-item">
            <span class="nav-detail-badge nav-detail-badge-type">${escHtml(p.source_type||'')}</span>
            <span class="nav-detail-item-name">${escHtml(p.source_name)}</span>
            ${p.description ? `<p class="nav-detail-item-desc">${escHtml(p.description.slice(0,280))}</p>` : ''}
          </div>`).join('')}
      </div>`;

    content.innerHTML = `
      <div class="nav-detail-id-row">
        <span class="nav-detail-id">${escHtml(d.mitre_id)}</span>
        ${d.url ? `<a href="${escHtml(d.url)}" target="_blank" rel="noopener" class="nav-detail-ext">↗ MITRE</a>` : ''}
      </div>
      <h3 class="nav-detail-title">${escHtml(d.name)}</h3>
      <div class="nav-detail-chips">${tacChips}</div>
      ${plats ? `<div class="nav-detail-meta">${t('mitre_platforms')}: ${escHtml(plats)}</div>` : ''}
      <p class="nav-detail-desc">${escHtml((d.description||'').slice(0,800))}</p>
      <div class="nav-detail-section">
        <div class="nav-detail-sec-label">${t('mitre_detection_refs')}</div>
        ${d.detection ? `<p class="nav-detail-item-desc" style="margin-bottom:.4rem">${escHtml(d.detection.slice(0,600))}</p>` : ''}
        ${(d.detection_refs||[]).length
          ? d.detection_refs.map(dr => `<div class="nav-detail-sec-item"><span class="nav-detail-badge nav-detail-badge-ds">${escHtml(dr.data_source ? dr.data_source + ': ' + dr.component : dr.component)}</span>${dr.description ? `<p class="nav-detail-item-desc">${escHtml(dr.description.slice(0,300))}</p>` : ''}</div>`).join('')
          : `<p class="nav-detail-hint">${t('mitre_detection_hint')}</p>`}
      </div>
      ${mitsHtml}${procsHtml}`;
  } catch {
    content.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_mitre')}</div>`;
  }
}

// ── MITRE search ────────────────────────────────────────
async function mitreSearch() {
  if (_mitreMode === 'matrix') {
    if (_matrixData) renderMatrix();
    return;
  }
  const q = $('mitre-q').value.trim();
  const resultEl = $('mitre-result');
  resultEl.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div><p style="margin-top:.75rem;font-size:.85rem;color:var(--text-2);font-family:var(--font-mono)">${t('mitre_searching')}</p></div>`;
  try {
    if (_mitreMode === 'car') {
      const data = await apiFetch(`/api/mitre/car?q=${encodeURIComponent(q)}&limit=80`, {}, 30000);
      const rows = data.results || [];
      resultEl.innerHTML = rows.length
        ? `<div class="mitre-grid">${rows.map(renderCarCard).join('')}</div>`
        : emptyState('search_off', t('mitre_no_results'));
    } else {
      const tactic = $('mitre-tactic').value;
      const data = await apiFetch(`/api/mitre/attack?q=${encodeURIComponent(q)}&tactic=${encodeURIComponent(tactic)}&limit=120`, {}, 30000);
      const rows = data.results || [];
      resultEl.innerHTML = rows.length
        ? `<div class="mitre-grid">${rows.map(renderTechCard).join('')}</div>`
        : emptyState('search_off', t('mitre_no_results'));
    }
    bindMitreCardToggles();
  } catch {
    resultEl.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_mitre')}</div>`;
  }
}

function renderTechCard(d) {
  const tactics = (d.tactics || []).map(x => `<span class="chip-badge chip-blue">${escHtml(x)}</span>`).join('');
  const plats = (d.platforms || []).slice(0, 6).join(', ');
  const sub = d.is_subtechnique ? ' <span class="chip-badge chip-grey">sub</span>' : '';
  return `
    <div class="mitre-card glass-tile" data-toggle>
      <div class="mitre-card-top">
        <span class="mitre-id">${escHtml(d.mitre_id)}</span>
        <span class="mitre-card-name">${escHtml(d.name)}</span>${sub}
        ${d.url ? `<a href="${escHtml(d.url)}" target="_blank" rel="noopener" class="mitre-ext" title="MITRE">↗</a>` : ''}
      </div>
      <div class="mitre-chips">${tactics}</div>
      <div class="mitre-card-body">
        <p class="mitre-desc">${escHtml((d.description || '').slice(0, 600))}</p>
        ${plats ? `<div class="mitre-meta-line"><b>${t('mitre_platforms')}:</b> ${escHtml(plats)}</div>` : ''}
        ${(d.data_sources||[]).length ? `<div class="mitre-meta-line"><b>${t('mitre_data_sources')}:</b> ${escHtml((d.data_sources||[]).slice(0,6).join(', '))}</div>` : ''}
        ${d.detection ? `<div class="mitre-meta-line"><b>${t('mitre_detection')}:</b> ${escHtml(d.detection.slice(0,500))}</div>` : ''}
        ${(d.detection_refs||[]).length ? `
          <div class="mitre-section-label mitre-sec-toggle">${t('mitre_detection_refs')}<span class="mitre-sec-count">${d.detection_refs.length}</span></div>
          <div class="mitre-section-body collapsed">
            ${d.detection_refs.map(dr => `
              <div class="mitre-sub-item">
                <span class="mitre-sub-id mitre-sub-id-ds">${escHtml(dr.data_source ? dr.data_source + ': ' + dr.component : dr.component)}</span>
                ${dr.description ? `<p class="mitre-sub-desc">${escHtml(dr.description.slice(0,300))}</p>` : ''}
              </div>`).join('')}
          </div>` : ''}
        ${(d.mitigations||[]).length ? `
          <div class="mitre-section-label mitre-sec-toggle">${t('mitre_mitigations')}<span class="mitre-sec-count">${d.mitigations.length}</span></div>
          <div class="mitre-section-body collapsed">
            ${d.mitigations.map(m => `
              <div class="mitre-sub-item">
                ${m.id ? `<span class="mitre-sub-id">${escHtml(m.id)}</span>` : ''}
                <span class="mitre-sub-name">${escHtml(m.name)}</span>
                ${m.description ? `<p class="mitre-sub-desc">${escHtml(m.description.slice(0,300))}</p>` : ''}
              </div>`).join('')}
          </div>` : ''}
        ${(d.procedures||[]).length ? `
          <div class="mitre-section-label mitre-sec-toggle">${t('mitre_procedures')}<span class="mitre-sec-count">${d.procedures.length}</span></div>
          <div class="mitre-section-body collapsed">
            ${d.procedures.map(p => `
              <div class="mitre-sub-item">
                <span class="mitre-sub-id mitre-sub-id-type">${escHtml(p.source_type||'')}</span>
                <span class="mitre-sub-name">${escHtml(p.source_name)}</span>
                ${p.description ? `<p class="mitre-sub-desc">${escHtml(p.description.slice(0,300))}</p>` : ''}
              </div>`).join('')}
          </div>` : ''}
      </div>
    </div>`;
}

function renderCarCard(d) {
  const techs = [...new Set((d.coverage || []).map(c => c.technique).filter(Boolean))];
  const techChips = techs.map(x => `<span class="chip-badge chip-purple">${escHtml(x)}</span>`).join('');
  const impls = (d.implementations || []).map(i =>
    `<div class="mitre-impl"><span class="mitre-impl-type">${escHtml(i.type || 'pseudocode')}</span>${i.name ? ` · ${escHtml(i.name)}` : ''}${i.code ? `<pre><code>${escHtml(i.code.slice(0, 600))}</code></pre>` : ''}</div>`
  ).join('');
  return `
    <div class="mitre-card glass-tile" data-toggle>
      <div class="mitre-card-top">
        <span class="mitre-id mitre-id-car">${escHtml(d.car_id)}</span>
        <span class="mitre-card-name">${escHtml(d.title)}</span>
        ${d.url ? `<a href="${escHtml(d.url)}" target="_blank" rel="noopener" class="mitre-ext" title="CAR">↗</a>` : ''}
      </div>
      <div class="mitre-chips">${techChips}</div>
      <div class="mitre-card-body">
        <p class="mitre-desc">${escHtml((d.description || '').slice(0, 600))}</p>
        ${impls ? `
          <div class="mitre-section-label mitre-sec-toggle">${t('mitre_implementations')}<span class="mitre-sec-count">${(d.implementations||[]).length}</span></div>
          <div class="mitre-section-body collapsed">${impls}</div>` : ''}
      </div>
    </div>`;
}

function bindMitreCardToggles() {
  document.querySelectorAll('#mitre-result .mitre-card[data-toggle]').forEach(card => {
    card.addEventListener('click', e => {
      if (e.target.closest('a,.mitre-sec-toggle')) return;
      card.classList.toggle('expanded');
    });
    card.querySelectorAll('.mitre-sec-toggle').forEach(tog => {
      tog.addEventListener('click', e => {
        e.stopPropagation();
        tog.classList.toggle('open');
        const body = tog.nextElementSibling;
        if (body && body.classList.contains('mitre-section-body')) {
          body.classList.toggle('collapsed');
        }
      });
    });
  });
}

async function mitreAsk() {
  const q = $('mitre-ask-q').value.trim();
  if (!q) return;
  const resultEl = $('mitre-result');
  resultEl.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div><p style="margin-top:.75rem;font-size:.85rem;color:var(--text-2);font-family:var(--font-mono)">${t('mitre_asking')}</p></div>`;
  const t0 = Date.now();
  try {
    const data = await apiFetch('/api/mitre/ask', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: q, lang: currentLang }),
    }, 300_000);
    const cited = [
      ...(data.cited_techniques || []).map(c => `<span class="chip-badge chip-blue">${escHtml(c.mitre_id)}</span>`),
      ...(data.cited_car || []).map(c => `<span class="chip-badge chip-purple">${escHtml(c.car_id)}</span>`),
    ].join('');
    resultEl.innerHTML = `
      <div class="summary-card" style="margin:1rem 1.5rem">
        <div class="md-body">${marked.parse(data.answer || '')}</div>
        ${cited ? `<div class="mitre-cited"><span class="mitre-cited-label">${t('mitre_cited')}:</span> ${cited}</div>` : ''}
      </div>`;
    highlightAll(resultEl);
    // Save to ask_logs
    const sources = [
      ...(data.cited_techniques||[]).map(c => c.mitre_id),
      ...(data.cited_car||[]).map(c => c.car_id),
    ];
    apiFetch('/api/mitre/ask-log', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: q, answer: data.answer||'', sources, lang: currentLang, duration_ms: Date.now()-t0 }),
    }, 5000).catch(() => {});
  } catch {
    resultEl.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_mitre')}</div>`;
  }
}

async function mitreUpdate() {
  const btn = $('btn-mitre-update');
  const orig = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<span class="material-symbols-outlined spin" style="font-size:15px">progress_activity</span> ${t('mitre_updating')}`;
  showToast(t('mitre_updating'));
  try {
    const r = await apiFetch('/api/mitre/update', { method: 'POST' }, 600_000);
    _matrixData = null;
    await loadMitreStats();
    showToast(`${t('mitre_update_done')}: ${r.techniques||0} ${t('mitre_techniques')} · ${r.car||0} CAR`);
  } catch {
    showToast(t('err_mitre'), true);
  } finally {
    btn.disabled = false;
    btn.innerHTML = orig;
  }
}

// ── Dashboard ─────────────────────────────────────────
async function loadDashboard() {
  const statsEl = $('dash-stats-row');
  const reportsEl = $('dash-reports');
  const actorsEl = $('dash-actors');
  if (!statsEl) return;
  statsEl.innerHTML = `<div class="dash-stat-card"><div class="thinking"><span></span><span></span><span></span></div></div>`;
  try {
    const data = await apiFetch('/api/dashboard', {}, 60000);
    const db = data.db_stats || {};
    statsEl.innerHTML = [
      { icon: 'forum',      label: t('dash_stat_ask'),     val: (db.ask_count  || 0).toLocaleString(), color: '#1a73e8' },
      { icon: 'saved_search', label: t('dash_stat_hunt'),  val: (db.hunt_count || 0).toLocaleString(), color: '#9334e6' },
      { icon: 'groups',     label: t('dash_stat_actors'),  val: (data.top_actors || []).length, color: '#d93025' },
      { icon: 'article',    label: t('dash_stat_reports'), val: (data.reports || []).length,    color: '#137333' },
    ].map(s => `
      <div class="dash-stat-card" style="--stat-color:${s.color}">
        <span class="material-symbols-outlined dash-stat-icon">${s.icon}</span>
        <div class="dash-stat-val">${s.val}</div>
        <div class="dash-stat-label">${s.label}</div>
      </div>`).join('');

    reportsEl.innerHTML = (data.reports || []).length
      ? (data.reports || []).map(r => `
          <div class="dash-report-card" data-report-id="${escHtml(r.id)}" data-report-name="${escHtml(r.name)}">
            <div class="dash-report-title">${escHtml(r.name)}</div>
            <div class="dash-report-meta">${escHtml(r.published || '—')}</div>
            ${r.description ? `<div class="dash-report-desc">${escHtml(r.description)}</div>` : ''}
            ${(r.labels||[]).map(l=>`<span class="chip-badge chip-blue">${escHtml(l)}</span>`).join('')}
          </div>`).join('')
      : `<p class="dash-empty">${t('dash_no_reports')}</p>`;

    actorsEl.innerHTML = (data.top_actors || []).length
      ? (data.top_actors || []).map(a => {
          const init = (a.name||'?')[0].toUpperCase();
          const typeLabel = a.entity_type === 'Intrusion-Set' ? 'Intrusion Set' : 'Threat Actor';
          return `<div class="dash-actor-row" data-actor-name="${escHtml(a.name)}">
            <div class="dash-actor-avatar">${escHtml(init)}</div>
            <div class="dash-actor-info">
              <div class="dash-actor-name">${escHtml(a.name)}</div>
              <div class="dash-actor-type">${typeLabel}</div>
            </div>
            ${(a.labels||[]).map(l=>`<span class="chip-badge chip-grey" style="font-size:.65rem">${escHtml(l)}</span>`).join('')}
          </div>`;
        }).join('')
      : `<p class="dash-empty">${t('dash_no_actors')}</p>`;

    // Click on report card → open report detail in actor tab
    reportsEl.querySelectorAll('[data-report-id]').forEach(card => {
      card.addEventListener('click', () => {
        switchTab('actor');
        openReport(card.dataset.reportId, card.dataset.reportName);
      });
    });
    // Click on actor row → open actor profile
    actorsEl.querySelectorAll('[data-actor-name]').forEach(row => {
      row.addEventListener('click', () => {
        switchTab('actor');
        openActorFromList(row.dataset.actorName);
      });
    });

    // update count badges
    const rCount = $('dash-reports-count');
    const aCount = $('dash-actors-count');
    if (rCount) rCount.textContent = (data.reports||[]).length;
    if (aCount) aCount.textContent = (data.top_actors||[]).length;

    // load ATT&CK mini
    renderAttckMini();
  } catch {
    statsEl.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_search')}</div>`;
  }
}

async function renderAttckMini() {
  const el = $('dash-attck-mini');
  const totalEl = $('dash-attck-total');
  if (!el) return;
  try {
    const data = await apiFetch('/api/attck/heatmap', {}, 60000);
    if (!data.tactics || !data.tactics.length) { el.innerHTML = `<span style="font-size:.72rem;color:var(--text-3);font-family:var(--font-mono)">No ATT&CK data</span>`; return; }
    if (totalEl) totalEl.textContent = data.total || 0;
    el.innerHTML = data.tactics.map((tac, i) => {
      const color = TACTIC_COLORS[i % TACTIC_COLORS.length];
      return `<div class="attck-mini-chip" title="${escHtml(tac.display)}" onclick="switchTab('attck');setTimeout(loadAttck,200)">
        <span class="tactic-dot" style="background:${color};box-shadow:0 0 4px ${color}"></span>
        <span style="color:var(--text-2)">${escHtml(tac.display.substring(0,16))}</span>
        <span class="attck-mini-count" style="color:${color}">${tac.count}</span>
      </div>`;
    }).join('');
  } catch { el.innerHTML = ''; }
}

// ── IOC Scoring ───────────────────────────────────────
$('btn-score').addEventListener('click', async () => {
  const raw = $('score-iocs').value.trim();
  if (!raw) { showToast(t('score_no_input'), true); return; }
  const iocs = raw.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  const resultEl = $('score-result');
  resultEl.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div><p style="margin-top:.75rem;font-size:.85rem;color:var(--md-on-surface-2)">${t('score_scoring')}</p></div>`;
  try {
    const data = await apiFetch('/api/ioc/score', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({ iocs }),
    }, 300_000);
    const results = (data.results || []).sort((a,b) => (b.score||0) - (a.score||0));
    resultEl.innerHTML = results.length
      ? `<div class="score-grid">${results.map(renderScoreCard).join('')}</div>`
      : emptyState('check_circle', t('score_not_found'));
  } catch {
    resultEl.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_score')}</div>`;
  }
});

const RISK_COLOR = { critical:'#c62828', high:'#e8710a', medium:'#f29900', low:'#137333', unknown:'#5f6368' };

function renderScoreCard(d) {
  const risk = d.risk || 'unknown';
  const score = d.score || 0;
  const color = RISK_COLOR[risk] || RISK_COLOR.unknown;
  const riskLabel = t(`risk_${risk}`);
  const actors = (d.threat_actors||[]).slice(0,3).map(e=>e.name).join(', ');
  const malware = (d.malware||[]).slice(0,3).map(e=>e.name).join(', ');
  return `
    <div class="score-card" style="--risk-color:${color}">
      <div class="score-card-top">
        <div class="score-ioc-name">${escHtml(d.ioc||'')}</div>
        <span class="chip-badge" style="background:${color};color:#fff;font-weight:700">${riskLabel}</span>
      </div>
      <div class="score-bar-wrap">
        <div class="score-bar" style="width:${score}%;background:${color}"></div>
      </div>
      <div class="score-num">${score}<span style="font-size:.75rem;opacity:.6">/100</span></div>
      ${d.found ? `
        ${actors ? `<div class="score-detail"><span class="material-symbols-outlined" style="font-size:14px;color:#d93025">gavel</span>${escHtml(actors)}</div>` : ''}
        ${malware ? `<div class="score-detail"><span class="material-symbols-outlined" style="font-size:14px;color:#f29900">bug_report</span>${escHtml(malware)}</div>` : ''}
      ` : `<div class="score-detail" style="color:var(--md-on-surface-2)">${t('score_not_found')}</div>`}
    </div>`;
}

// ── Actor Compare ─────────────────────────────────────
$('btn-compare').addEventListener('click', async () => {
  const a = $('compare-a').value.trim();
  const b = $('compare-b').value.trim();
  if (!a || !b) { showToast(t('compare_need_both'), true); return; }
  const resultEl = $('compare-result');
  resultEl.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div><p style="margin-top:.75rem;font-size:.85rem;color:var(--md-on-surface-2)">${t('compare_loading')}</p></div>`;
  try {
    const data = await apiFetch('/api/actor/compare', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({ actor_a: a, actor_b: b }),
    }, 120_000);
    if (!data.found) {
      resultEl.innerHTML = emptyState('search_off', t('compare_not_found'));
      return;
    }
    resultEl.innerHTML = renderCompareResult(data);
  } catch {
    resultEl.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_compare')}</div>`;
  }
});
$('compare-a').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-compare').click(); });
$('compare-b').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-compare').click(); });

function renderCompareResult(data) {
  const { actor_a: a, actor_b: b, shared, unique_a, unique_b, similarity } = data;
  const simColor = similarity >= 70 ? '#d93025' : similarity >= 40 ? '#f29900' : '#137333';

  function miniProfile(actor, uniq, isA) {
    const cats = [
      {key:'ttps', icon:'shield', label: t('sec_ttps')},
      {key:'malware', icon:'bug_report', label: t('sec_malware')},
      {key:'campaigns', icon:'flag', label: t('sec_campaigns')},
      {key:'sectors', icon:'business', label: t('sec_sectors')},
    ];
    return `<div class="compare-col">
      <div class="compare-col-header" style="background:${isA?'#1a73e826':'#9334e626'}">
        <strong>${escHtml(actor.name)}</strong>
        <span class="chip-badge chip-grey">${escHtml(actor.entity_type||'')}</span>
      </div>
      ${cats.map(c => {
        const items = (uniq[c.key]||[]).slice(0,8);
        if (!items.length) return '';
        return `<div class="compare-section">
          <div class="section-header" style="font-size:.82rem;padding:.5rem 0 .3rem">
            <span class="material-symbols-outlined" style="font-size:15px">${c.icon}</span>
            ${c.label}
            <span class="chip-badge chip-grey" style="font-size:.65rem;height:18px;padding:0 .4rem">${items.length}</span>
          </div>
          <div class="entity-wrap">
            ${items.map(e=>`<span class="entity-chip">${escHtml(e.name||'')}</span>`).join('')}
          </div>
        </div>`;
      }).join('')}
    </div>`;
  }

  function sharedSection() {
    const cats = [
      {key:'ttps', icon:'shield', label: t('sec_ttps')},
      {key:'malware', icon:'bug_report', label: t('sec_malware')},
      {key:'campaigns', icon:'flag', label: t('sec_campaigns')},
      {key:'sectors', icon:'business', label: t('sec_sectors')},
    ];
    const parts = cats.map(c => {
      const items = (shared[c.key]||[]).slice(0,10);
      if (!items.length) return '';
      return `<div class="compare-section">
        <div class="section-header" style="font-size:.82rem;padding:.5rem 0 .3rem">
          <span class="material-symbols-outlined" style="font-size:15px">${c.icon}</span>${c.label}
        </div>
        <div class="entity-wrap">${items.map(e=>`<span class="entity-chip" style="border-color:#f29900">${escHtml(e.name||'')}</span>`).join('')}</div>
      </div>`;
    }).join('');
    return parts ? `<div class="compare-shared-block"><div class="compare-shared-title">
      <span class="material-symbols-outlined" style="font-size:16px">link</span>
      ${t('compare_shared')} ${t('sec_ttps')} · ${t('sec_malware')} · ${t('sec_campaigns')}
    </div>${parts}</div>` : '';
  }

  return `
    <div style="padding:1rem 1.5rem 0">
      <div class="compare-sim-row">
        <span style="font-size:.9rem;color:var(--md-on-surface-2)">${t('compare_similarity')}</span>
        <span class="compare-sim-badge" style="background:${simColor}">${similarity}%</span>
      </div>
    </div>
    ${sharedSection()}
    <div class="compare-cols">
      ${miniProfile(a, unique_a, true)}
      ${miniProfile(b, unique_b, false)}
    </div>`;
}

// Dashboard refresh
const dashRefreshBtn = $('btn-dash-refresh');
if (dashRefreshBtn) dashRefreshBtn.addEventListener('click', loadDashboard);

// Quick action buttons in bento
document.querySelectorAll('.quick-action-btn[data-switch]').forEach(btn => {
  btn.addEventListener('click', () => switchTab(btn.dataset.switch));
});

// ── MITRE knowledge base controls ─────────────────────
document.querySelectorAll('.mitre-mode-btn[data-mmode]').forEach(b =>
  b.addEventListener('click', () => setMitreMode(b.dataset.mmode)));
const mSearchBtn = $('btn-mitre-search');
if (mSearchBtn) mSearchBtn.addEventListener('click', mitreSearch);
const mQ = $('mitre-q');
if (mQ) {
  mQ.addEventListener('keydown', e => { if (e.key === 'Enter') mitreSearch(); });
  // Live filter for matrix mode
  mQ.addEventListener('input', () => {
    if (_mitreMode !== 'matrix' || !_matrixData) return;
    clearTimeout(_matrixSearchTimer);
    _matrixSearchTimer = setTimeout(renderMatrix, 180);
  });
}
const mPlatform = $('mitre-platform');
if (mPlatform) mPlatform.addEventListener('change', () => { if (_matrixData) renderMatrix(); });
const mAskBtn = $('btn-mitre-ask');
if (mAskBtn) mAskBtn.addEventListener('click', mitreAsk);
const mUpdBtn = $('btn-mitre-update');
if (mUpdBtn) mUpdBtn.addEventListener('click', mitreUpdate);

// ── RAG refresh ───────────────────────────────────────
const _ragRefreshBtn = $('btn-rag-refresh');
if (_ragRefreshBtn) {
  _ragRefreshBtn.addEventListener('click', async () => {
    const statusEl = $('rag-refresh-status');
    _ragRefreshBtn.disabled = true;
    _ragRefreshBtn.innerHTML = `<span class="material-symbols-outlined spin" style="font-size:15px">progress_activity</span> ${t('rag_refreshing')}`;
    if (statusEl) statusEl.textContent = t('rag_refreshing');
    try {
      const r = await apiFetch('/api/rag/refresh', { method: 'POST' }, 300_000);
      const msg = `${t('rag_refresh_done')} · ${r.ingested || 0} docs`;
      if (statusEl) statusEl.textContent = msg;
      showToast(msg);
    } catch {
      if (statusEl) statusEl.textContent = currentLang === 'zh-TW' ? '更新失敗' : 'Refresh failed';
      showToast(currentLang === 'zh-TW' ? '更新 RAG 失敗' : 'RAG refresh failed', true);
    } finally {
      _ragRefreshBtn.disabled = false;
      _ragRefreshBtn.innerHTML = `<span class="material-symbols-outlined" style="font-size:15px">database_upload</span> <span data-i18n="btn_rag_refresh">${t('btn_rag_refresh')}</span>`;
    }
  });
}

// ── Timeline controls ─────────────────────────────────
const tlBtn = $('btn-timeline');
if (tlBtn) tlBtn.addEventListener('click', () => {
  const n = $('timeline-name').value.trim();
  if (n) loadTimeline(n);
});
const tlInput = $('timeline-name');
if (tlInput) tlInput.addEventListener('keydown', e => {
  if (e.key === 'Enter') { const n = e.target.value.trim(); if (n) loadTimeline(n); }
});

// ── Regional dashboard controls ───────────────────────
const regRefreshBtn = $('btn-regional-refresh');
if (regRefreshBtn) regRefreshBtn.addEventListener('click', () => { _regionalData = null; loadRegional(); });

document.querySelectorAll('.reg-filter-btn[data-regfilter]').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.reg-filter-btn').forEach(b => b.classList.toggle('active', b === btn));
    _regFilter = btn.dataset.regfilter;
    if (_regionalData) renderRegionalGroups();
    else loadRegional();
  });
});

// ── ATT&CK Heatmap ────────────────────────────────────
$('btn-attck-load').addEventListener('click', loadAttck);

async function loadAttck() {
  const resultEl = $('attck-result');
  resultEl.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div><p style="margin-top:.75rem;font-size:.85rem;color:var(--md-on-surface-2)">${t('attck_loading')}</p></div>`;
  try {
    const data = await apiFetch('/api/attck/heatmap', {}, 120_000);
    if (!data.tactics || !data.tactics.length) {
      resultEl.innerHTML = emptyState('security', t('attck_no_data'));
      return;
    }
    resultEl.innerHTML = renderAttck(data);
  } catch {
    resultEl.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_attck')}</div>`;
  }
}

const TACTIC_COLORS = [
  '#b71c1c','#880e4f','#4a148c','#1a237e','#0d47a1','#006064','#1b5e20',
  '#33691e','#e65100','#bf360c','#3e2723','#263238','#37474f','#4e342e',
];

function renderAttck(data) {
  const total = data.total || 0;
  const tactics = data.tactics || [];
  const cards = tactics.map((tac, i) => {
    const color = TACTIC_COLORS[i % TACTIC_COLORS.length];
    const chips = tac.techniques.slice(0, 40).map(tech => {
      const label = tech.mitre_id ? `${tech.mitre_id} ${tech.name}` : tech.name;
      return `<span class="attck-chip" title="${escHtml(tech.name)}">${escHtml(label.substring(0,32))}</span>`;
    }).join('');
    const more = tac.techniques.length > 40 ? `<span class="attck-more">+${tac.techniques.length-40}</span>` : '';
    return `
      <div class="attck-card">
        <div class="attck-card-header" style="background:${color}">
          <span class="attck-tactic-name">${escHtml(tac.display)}</span>
          <span class="attck-count-badge">${tac.count}</span>
        </div>
        <div class="attck-chips">${chips}${more}</div>
      </div>`;
  }).join('');

  return `
    <div style="padding:.75rem 1.5rem">
      <span class="chip-badge chip-blue">${t('attck_total')}: ${total}</span>
    </div>
    <div class="attck-grid">${cards}</div>`;
}

// ── Hunt Query ────────────────────────────────────────
$('btn-hunt').addEventListener('click', async () => {
  const iocs     = $('hunt-iocs').value.split('\n').map(s => s.trim()).filter(Boolean);
  const ttps     = $('hunt-ttps').value.split('\n').map(s => s.trim()).filter(Boolean);
  const context  = $('hunt-context').value.trim();
  const platform = $('hunt-platform').value;

  if (!iocs.length && !ttps.length) {
    showToast(t('need_ioc_ttp'), true);
    return;
  }

  try {
    const data = await apiFetch('/api/hunt', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ platform, iocs, ttps, context, lang: currentLang }),
    }, 180_000);
    if (!data.result) throw new Error('Empty response from LLM');
    const huntEl = $('hunt-result');
    huntEl.innerHTML = `<div class="md-body">${marked.parse(data.result)}</div>`;
    highlightAll(huntEl);
  } catch (err) {
    $('hunt-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_hunt')}<br><small style="opacity:.7">${escHtml(err.message)}</small></div>`;
  }
});

// ── SIEM Alert Enrichment ─────────────────────────────
$('btn-alert-enrich').addEventListener('click', async () => {
  const text = $('alert-text').value.trim();
  if (!text) return;
  const resultEl = $('alert-result');
  resultEl.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div><p style="margin-top:.75rem;font-size:.85rem;color:var(--md-on-surface-2)">${t('alert_extracting')}</p></div>`;
  try {
    const data = await apiFetch('/api/alert/enrich', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_text: text, lang: currentLang }),
    }, 300_000);
    resultEl.innerHTML = renderAlertResult(data);
    highlightAll(resultEl);
  } catch {
    resultEl.innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_alert')}</div>`;
  }
});

function renderAlertResult(data) {
  const { iocs, pivots, summary } = data;

  const iocChips = iocs.length
    ? iocs.map(ioc => `<span class="chip-badge chip-blue">${escHtml(ioc)}</span>`).join(' ')
    : `<span class="chip-badge chip-grey">${t('alert_no_iocs')}</span>`;

  const pivotCards = (pivots || []).map(p => `
    <div class="alert-ioc-card">${renderPivot(p, true)}</div>`).join('');

  const summaryHtml = `<div class="summary-card"><div class="md-body">${marked.parse(summary || '')}</div></div>`;

  return `
    <div style="padding:1.25rem 2rem">
      <div class="section-header">
        <span class="material-symbols-outlined">tag</span>
        ${t('alert_iocs_label')}
        <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${iocs.length}</span>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:.4rem;margin-bottom:1.25rem">${iocChips}</div>

      <div class="section-header">
        <span class="material-symbols-outlined">auto_awesome</span>
        ${t('alert_triage_label')}
      </div>
      ${summaryHtml}

      ${pivots.length ? `
        <div class="section-header" style="margin-top:1rem">
          <span class="material-symbols-outlined">radar</span>
          ${t('alert_pivot_label')}
          <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${pivots.length}</span>
        </div>
        <div style="margin-top:.5rem">${pivotCards}</div>
      ` : ''}
    </div>`;
}

// ── Actor navigation stack ────────────────────────────
const actorNav = [];   // [{type:'list'}, {type:'profile', name, data}, {type:'report', id, name}]

function actorBreadcrumb() {
  const bc = $('actor-breadcrumb');
  if (actorNav.length === 0) { bc.classList.add('hidden'); return; }
  bc.classList.remove('hidden');

  const home = `<span class="breadcrumb-item" onclick="actorNavGo(0)">
    <span class="material-symbols-outlined" style="font-size:15px">groups</span>
    ${currentLang === 'zh-TW' ? '全部威脅者' : 'All Actors'}
  </span>`;

  const crumbs = actorNav.map((s, i) => {
    const isLast = i === actorNav.length - 1;
    const cls = isLast ? 'breadcrumb-item current' : 'breadcrumb-item';
    if (s.type === 'list') return '';
    if (s.type === 'profile') return `
      <span class="breadcrumb-sep">›</span>
      <span class="${cls}" onclick="${isLast ? '' : `actorNavGo(${i + 1})`}">${escHtml(s.name)}</span>`;
    if (s.type === 'report') return `
      <span class="breadcrumb-sep">›</span>
      <span class="${cls}">${escHtml(s.name)}</span>`;
    return '';
  }).join('');

  bc.innerHTML = home + crumbs;
}

function actorNavGo(idx) {
  // idx 0 = list, idx n = nth item
  if (idx === 0) {
    actorNav.length = 0;
    actorNav.push({ type: 'list' });
    actorBreadcrumb();
    loadActorList();
    return;
  }
  actorNav.splice(idx);
  const s = actorNav[actorNav.length - 1];
  actorBreadcrumb();
  if (s.type === 'profile') { $('actor-result').innerHTML = renderActor(s.data); bindActorButtons(s.data); }
  if (s.type === 'list') loadActorList(false);
}

// ── Actor Profile ─────────────────────────────────────
let _lastActorName = '';

$('btn-actor').addEventListener('click', async () => {
  const name = $('actor-name').value.trim();
  if (!name) return;
  _lastActorName = name;
  actorNav.length = 0;
  try {
    const data = await apiFetch(`/api/actor?name=${encodeURIComponent(name)}`);
    actorNav.push({ type: 'profile', name: data.name || name, data });
    actorBreadcrumb();
    $('actor-result').innerHTML = renderActor(data);
    bindActorButtons(data);
  } catch {
    $('actor-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_actor')}</div>`;
  }
});
$('actor-name').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-actor').click(); });

// Event delegation for actor-result clicks
$('actor-result').addEventListener('click', e => {
  const actorCard = e.target.closest('[data-actor-name]');
  if (actorCard) { openActorFromList(actorCard.dataset.actorName); return; }

  const reportCard = e.target.closest('[data-report-id]');
  if (reportCard) { openReport(reportCard.dataset.reportId, reportCard.dataset.reportName); return; }
});

// List all actors
$('btn-actor-list').addEventListener('click', () => {
  actorNav.length = 0;
  actorNav.push({ type: 'list' });
  actorBreadcrumb();
  loadActorList();
});

async function loadActorList(fetch = true) {
  const el = $('actor-result');
  if (!fetch) { el.innerHTML = el._listCache || ''; return; }
  try {
    const data = await apiFetch('/api/actors?limit=100');
    const html = renderActorList(data.actors || []);
    el.innerHTML = html;
    el._listCache = html;
  } catch {
    el.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_actor')}</div>`;
  }
}

function renderActorList(actors) {
  if (!actors.length) return emptyState('groups', currentLang === 'zh-TW' ? 'OpenCTI 中沒有找到威脅者' : 'No threat actors found');
  const cards = actors.map((a, i) => {
    const initial = (a.name || '?')[0].toUpperCase();
    const typeLabel = a.entity_type === 'Intrusion-Set'
      ? (currentLang === 'zh-TW' ? '入侵集合' : 'Intrusion Set')
      : (currentLang === 'zh-TW' ? '威脅行為者' : 'Threat Actor');
    const aliases = (a.aliases || []).slice(0, 2).join(' · ');
    const labels = (a.labels || []).slice(0, 3).map(l => `<span class="chip-badge chip-blue">${escHtml(l)}</span>`).join('');
    return `<div class="actor-list-card" data-actor-name="${escHtml(a.name)}" style="animation-delay:${i * 20}ms">
      <div class="actor-list-card-top">
        <div class="actor-list-avatar">${escHtml(initial)}</div>
        <div>
          <div class="actor-list-name">${escHtml(a.name)}</div>
          <div class="actor-list-type">${typeLabel}</div>
        </div>
      </div>
      ${aliases ? `<div class="actor-list-alias">${escHtml(aliases)}</div>` : ''}
      ${labels ? `<div class="actor-list-labels">${labels}</div>` : ''}
    </div>`;
  }).join('');
  return `<div class="actor-list-grid">${cards}</div>`;
}

async function openActorFromList(name) {
  try {
    const data = await apiFetch(`/api/actor?name=${encodeURIComponent(name)}`);
    actorNav.push({ type: 'profile', name: data.name || name, data });
    actorBreadcrumb();
    $('actor-result').innerHTML = renderActor(data);
    bindActorButtons(data);
    $('actor-result').scrollTop = 0;
  } catch {
    $('actor-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_actor')}</div>`;
  }
}

function bindActorButtons(d) {
  // AI summary button
  const btnSummary = document.getElementById('actor-btn-summary');
  if (btnSummary) {
    btnSummary.addEventListener('click', async () => {
      const box = document.getElementById('actor-summary-box');
      document.getElementById('actor-summary-card').classList.remove('hidden');
      const origHTML = btnSummary.innerHTML;
      btnSummary.disabled = true;
      btnSummary.innerHTML = `<span class="material-symbols-outlined spin" style="font-size:18px">progress_activity</span> ${currentLang === 'zh-TW' ? '分析中…' : 'Analyzing…'}`;
      box.innerHTML = `<div class="thinking"><span></span><span></span><span></span></div>`;
      try {
        const res = await apiFetch(
          `/api/actor/summary?name=${encodeURIComponent(d.name)}&lang=${currentLang}`
        );
        box.innerHTML = `<div class="md-body">${marked.parse(res.summary || '')}</div>`;
        highlightAll(box);
        btnSummary.style.display = 'none';
      } catch {
        box.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_actor')}</div>`;
        btnSummary.innerHTML = origHTML;
        btnSummary.disabled = false;
      }
    });
  }

  // Reports toggle button
  const btnReports = document.getElementById('actor-btn-reports');
  const reportsSection = document.getElementById('actor-reports-section');
  if (btnReports && reportsSection) {
    btnReports.addEventListener('click', () => {
      const open = reportsSection.style.display !== 'none';
      reportsSection.style.display = open ? 'none' : 'block';
      btnReports.querySelector('[data-icon]').textContent = open ? 'expand_more' : 'expand_less';
    });
  }
}

function renderActor(d) {
  if (!d.found) return emptyState('person_search', t('actor_not_found', { name: d.name }));

  const aliases = (d.aliases || []).length
    ? `<div class="actor-aliases">${t('also_known_as')}${d.aliases.map(escHtml).join(' · ')}</div>` : '';

  const metaDefs = [
    { tk: 'stat_soph',  val: d.sophistication },
    { tk: 'stat_res',   val: d.resource_level },
    { tk: 'stat_motiv', val: d.primary_motivation },
    { tk: 'stat_first', val: d.first_seen },
    { tk: 'stat_last',  val: d.last_seen },
  ];

  const metaItems = metaDefs.filter(m => m.val).map(m => `
    <div class="stat-chip">
      <span class="stat-label">${t(m.tk)}</span>
      <span class="stat-value">${escHtml(m.val)}</span>
    </div>`).join('');

  const labelBadges = (d.labels || []).map(l =>
    `<span class="chip-badge chip-blue">${escHtml(l)}</span>`).join(' ');

  const reports = d.reports || [];
  const reportCards = reports.map((r, i) => `
    <div class="report-card" data-report-id="${escHtml(r.id)}" data-report-name="${escHtml(r.name)}"
         style="animation-delay:${i * 40}ms; cursor:pointer">
      <div class="report-card-top">
        <div class="report-card-icon">
          <span class="material-symbols-outlined">article</span>
        </div>
        <span class="report-card-date">${escHtml(r.published || '—')}</span>
      </div>
      <div class="report-card-name">${escHtml(r.name)}</div>
      ${r.description ? `<div class="report-card-desc">${escHtml(r.description)}</div>` : ''}
      <div style="margin-top:.4rem;display:flex;align-items:center;gap:.25rem;font-size:.72rem;color:var(--md-primary)">
        <span class="material-symbols-outlined" style="font-size:14px">open_in_new</span>
        ${currentLang === 'zh-TW' ? '查看詳情' : 'View details'}
      </div>
    </div>`).join('');

  const aiLabel      = currentLang === 'zh-TW' ? 'AI 動態摘要' : 'AI Activity Summary';
  const reportLabel  = currentLang === 'zh-TW' ? `相關報告 (${reports.length})` : `Related Reports (${reports.length})`;

  // Action buttons row
  const actionRow = `
    <div class="actor-actions">
      <button id="actor-btn-summary" class="btn-tonal btn-ai">
        <span class="material-symbols-outlined" style="font-size:18px">auto_awesome</span>
        ${aiLabel}
      </button>
      ${reports.length ? `
      <button id="actor-btn-reports" class="btn-tonal btn-reports">
        <span class="material-symbols-outlined" style="font-size:18px">article</span>
        ${reportLabel}
        <span data-icon class="material-symbols-outlined" style="font-size:18px">expand_more</span>
      </button>` : ''}
    </div>`;

  // Summary placeholder (filled by AI on button click)
  const summarySection = `
    <div class="summary-card hidden" id="actor-summary-card">
      <div id="actor-summary-box"></div>
    </div>`;

  // Reports section (hidden by default)
  const reportsSection = reports.length
    ? `<div id="actor-reports-section" style="display:none">
        <div class="section-header">
          <span class="material-symbols-outlined">article</span>
          ${currentLang === 'zh-TW' ? '相關報告' : 'Related Reports'}
          <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${reports.length}</span>
        </div>
        <div class="reports-grid">${reportCards}</div>
      </div>`
    : '';

  const header = `
    <div class="actor-card">
      ${actionRow}
      ${summarySection}
      <div class="actor-name">${escHtml(d.name)}</div>
      ${aliases}
      ${d.description ? `<div class="actor-desc">${escHtml(d.description.substring(0,500))}${d.description.length > 500 ? '…' : ''}</div>` : ''}
      ${metaItems ? `<div class="actor-stats">${metaItems}</div>` : ''}
      ${labelBadges ? `<div style="display:flex;flex-wrap:wrap;gap:.35rem;margin-top:.5rem">${labelBadges}</div>` : ''}
    </div>
    ${reportsSection}`;

  const defs = [
    { key: 'ttps',      icon: 'swords',        tk: 'sec_ttps',      showMitre: true },
    { key: 'malware',   icon: 'bug_report',     tk: 'sec_malware',   showMitre: false },
    { key: 'tools',     icon: 'construction',   tk: 'sec_tools',     showMitre: false },
    { key: 'campaigns', icon: 'flag',           tk: 'sec_campaigns', showMitre: false },
    { key: 'iocs',      icon: 'link',           tk: 'sec_indicators',showMitre: false },
    { key: 'sectors',   icon: 'business',       tk: 'sec_sectors',   showMitre: false },
    { key: 'countries', icon: 'public',         tk: 'sec_countries', showMitre: false },
  ];

  const sections = defs.map(def => {
    const items = d[def.key] || [];
    if (!items.length) return '';
    const chips = items.map(item => `
      <span class="entity-chip">
        ${def.showMitre && item.mitre_id ? `<span class="mitre">${escHtml(item.mitre_id)}</span>` : ''}
        ${escHtml(item.name)}
      </span>`).join('');
    return `
      <div class="section-header">
        <span class="material-symbols-outlined">${def.icon}</span>
        ${t(def.tk)}
        <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${items.length}</span>
      </div>
      <div class="entity-wrap">${chips}</div>`;
  }).join('');

  return header + (sections || emptyState('device_hub', t('no_relation')));
}

// ── Report detail ─────────────────────────────────────
async function openReport(id, name) {
  actorNav.push({ type: 'report', id, name });
  actorBreadcrumb();
  const el = $('actor-result');
  el.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div></div>`;
  try {
    const d = await apiFetch(`/api/report?id=${encodeURIComponent(id)}`);
    if (!d.found) { el.innerHTML = emptyState('article', currentLang === 'zh-TW' ? '找不到報告詳情' : 'Report not found'); return; }

    const labelBadges = (d.labels || []).map(l => `<span class="chip-badge chip-blue">${escHtml(l)}</span>`).join(' ');

    const objGroups = {};
    for (const o of (d.objects || [])) {
      const k = o.type || 'other';
      (objGroups[k] = objGroups[k] || []).push(o);
    }
    const objSections = Object.entries(objGroups).map(([type, items]) => `
      <div class="section-header" style="margin-top:1rem">
        <span class="material-symbols-outlined">link</span>
        ${escHtml(type)} <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${items.length}</span>
      </div>
      <div class="entity-wrap">${items.map(o => `<span class="entity-chip">${escHtml(o.name)}</span>`).join('')}</div>
    `).join('');

    el.innerHTML = `
      <div class="report-detail-card">
        <div class="report-detail-title">${escHtml(d.name)}</div>
        <div class="report-detail-meta">
          <span><span class="material-symbols-outlined" style="font-size:15px;vertical-align:middle">calendar_today</span> ${escHtml(d.published?.substring(0,10) || '—')}</span>
          ${labelBadges}
        </div>
        ${d.description ? `<div class="report-detail-desc">${escHtml(d.description)}</div>` : ''}
      </div>
      ${objSections}`;
    el.scrollTop = 0;
  } catch {
    el.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_search')}</div>`;
  }
}

// ── Search ────────────────────────────────────────────
$('btn-search').addEventListener('click', async () => {
  const q    = $('search-query').value.trim();
  const type = $('search-type').value;
  if (!q) return;
  try {
    const data = await apiFetch(`/api/search?q=${encodeURIComponent(q)}&type=${type}`);
    const container = $('search-results');
    if (!data.results?.length) {
      container.innerHTML = emptyState('search_off', t('no_results'));
      return;
    }
    container.innerHTML = data.results.map((r, i) => `
      <div class="md-card" style="animation-delay:${i*30}ms">
        <div class="card-title">${escHtml(r.name || r.standard_id || r.id)}</div>
        <div class="card-meta">${r.description
          ? escHtml(r.description.substring(0, 280)) + (r.description.length > 280 ? '…' : '')
          : `<em>${t('no_desc')}</em>`}</div>
      </div>`).join('');
  } catch {
    $('search-results').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_search')}</div>`;
  }
});
$('search-query').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-search').click(); });

// ── Logs ─────────────────────────────────────────────
let _currentLogType = 'ask';
let _allLogs = [];

function switchTab(tab) {
  // nav items
  document.querySelectorAll('.rail-item, .bnav-item').forEach(n =>
    n.classList.toggle('active', n.dataset.tab === tab));
  // tab content panels
  document.querySelectorAll('.tab-content').forEach(c => {
    const on = c.id === `tab-${tab}`;
    c.classList.toggle('active', on);
    c.classList.toggle('hidden', !on);
  });
  // left workspace panel
  document.querySelectorAll('.wsp').forEach(w => w.classList.add('hidden'));
  const wsp = document.getElementById(`wsp-${tab}`);
  if (wsp) wsp.classList.remove('hidden');
  // side-effects
  if (tab === 'logs') loadLogs(_currentLogType);
  if (tab === 'dashboard') loadDashboard();
  if (tab === 'regional' && !_regionalData) loadRegional();
  if (tab === 'mitre') { loadMitreStats(); if (_mitreMode === 'matrix') loadMitreMatrix(); }
}

function fmtTs(iso) {
  if (!iso) return '—';
  const d = new Date(iso.endsWith('Z') ? iso : iso + 'Z');
  if (isNaN(d)) return iso;
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}  ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtDuration(ms) {
  if (!ms) return '—';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms/1000).toFixed(1)} 秒`;
}

function highlight(text, query) {
  if (!query || !text) return escHtml(text || '');
  const safe = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return escHtml(text).replace(new RegExp(`(${safe})`, 'gi'),
    '<mark class="log-hl">$1</mark>');
}

async function loadLogs(type) {
  _currentLogType = type;
  document.querySelectorAll('.logs-tab-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.log === type));

  // Reset search
  const searchEl = $('logs-search');
  if (searchEl) searchEl.value = '';
  const clearBtn = $('logs-search-clear');
  if (clearBtn) clearBtn.classList.add('hidden');

  // Stats
  try {
    const stats = await apiFetch('/api/logs/stats');
    const zh = currentLang === 'zh-TW';
    $('logs-stats').innerHTML = [
      { icon: 'forum',        lbl: zh ? 'AI 詢問' : 'Ask Queries',    val: stats.ask_count.toLocaleString() },
      { icon: 'menu_book',    lbl: zh ? '知識庫詢問' : 'KB Queries',  val: (stats.mitre_count||0).toLocaleString() },
      { icon: 'manage_search',lbl: zh ? '威脅獵捕' : 'Hunt Queries',  val: stats.hunt_count.toLocaleString() },
      { icon: 'timer',        lbl: zh ? '平均回答' : 'Avg Ask',       val: fmtDuration(stats.ask_avg_ms) },
    ].map(s => `<div class="logs-stat-chip">
      <span class="material-symbols-outlined stat-icon">${s.icon}</span>
      <div><div class="stat-val">${s.val}</div><div class="stat-lbl">${s.lbl}</div></div>
    </div>`).join('');
  } catch { $('logs-stats').innerHTML = ''; }

  const el = $('logs-result');
  el.innerHTML = `<div class="spinner-wrap"><span class="spinner"></span></div>`;

  try {
    const data = await apiFetch(`/api/logs/${type}?limit=200`);
    _allLogs = data.logs || [];
    renderFilteredLogs('');
  } catch {
    el.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>Failed to load logs</div>`;
  }
}

function renderFilteredLogs(query) {
  const el = $('logs-result');
  const q = query.trim().toLowerCase();
  const filtered = !q ? _allLogs : _allLogs.filter(log => {
    const haystack = [
      log.question || '', log.answer || '', log.result || '',
      log.platform || '', log.context || '',
      ...(log.iocs || []), ...(log.ttps || []),
    ].join(' ').toLowerCase();
    return haystack.includes(q);
  });

  const countEl = $('logs-count');
  if (countEl) {
    if (q) {
      countEl.textContent = currentLang === 'zh-TW'
        ? `找到 ${filtered.length} / ${_allLogs.length} 筆`
        : `${filtered.length} / ${_allLogs.length} results`;
      countEl.style.display = '';
    } else {
      countEl.textContent = currentLang === 'zh-TW'
        ? `共 ${_allLogs.length} 筆記錄`
        : `${_allLogs.length} total`;
      countEl.style.display = '';
    }
  }

  if (!_allLogs.length) {
    el.innerHTML = emptyState('history', currentLang === 'zh-TW' ? '尚無記錄' : 'No logs yet');
    return;
  }
  if (!filtered.length) {
    el.innerHTML = emptyState('search_off', currentLang === 'zh-TW' ? '沒有符合的記錄' : 'No matching logs');
    return;
  }

  el.innerHTML = filtered.map((log, i) => renderLogCard(log, _currentLogType, i, q)).join('');
  highlightAll(el);   // syntax-highlight code blocks before height calc

  // Wire toggle buttons
  el.querySelectorAll('.log-toggle-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const card = btn.closest('.log-card');
      const body = card.querySelector('.log-body');
      const open = card.classList.toggle('log-open');
      body.style.maxHeight = open ? body.scrollHeight + 'px' : '0';
      btn.querySelector('.material-symbols-outlined').textContent = open ? 'expand_less' : 'expand_more';
    });
  });

  el.querySelectorAll('.hunt-copy-btn[data-copy]').forEach(btn => {
    btn.addEventListener('click', () => {
      navigator.clipboard.writeText(btn.dataset.copy).then(() => {
        btn.textContent = '✓';
        setTimeout(() => { btn.textContent = '⎘'; }, 1200);
      });
    });
  });
}

function renderLogCard(log, type, i, query = '') {
  const ts = fmtTs(log.created_at);
  const dur = fmtDuration(log.duration_ms);
  const langBadge = log.lang === 'zh-TW' ? '繁中' : 'EN';

  if (type === 'ask' || type === 'mitre') {
    const isMitre = type === 'mitre';
    const sources = (() => { try { return JSON.parse(log.sources || '[]'); } catch { return []; } })();
    const displayQ = isMitre ? log.question.replace(/^\[MITRE KB\]\s*/, '') : log.question;

    let srcRows = '';
    if (isMitre) {
      // sources are MITRE IDs (strings), not objects
      srcRows = sources.map(id => {
        const cls = /^CAR-/.test(id) ? 'chip-purple' : 'chip-blue';
        return `<span class="chip-badge ${cls}">${escHtml(String(id))}</span>`;
      }).join('');
    } else {
      const typeMap = { indicator: { cls: 'chip-blue', icon: 'tag' }, report: { cls: 'chip-grey', icon: 'description' }, 'threat-actor': { cls: 'chip-orange', icon: 'person' } };
      srcRows = sources.map(s => {
        const m = typeMap[s.type] || { cls: 'chip-grey', icon: 'circle' };
        return `<span class="chip-badge ${m.cls} chip-src">
          <span class="material-symbols-outlined" style="font-size:11px;vertical-align:middle">${m.icon}</span>
          ${highlight(s.name || '', query)}
        </span>`;
      }).join('');
    }

    const answerHtml = marked.parse(log.answer || '');
    const typeIcon   = isMitre ? 'menu_book' : 'forum';
    const typeClass  = isMitre ? 'mitre' : 'ask';

    return `<div class="log-card" data-idx="${i}">
      <div class="log-card-top">
        <div class="log-top-left">
          <span class="log-type-icon ${typeClass}"><span class="material-symbols-outlined">${typeIcon}</span></span>
          <div class="log-q">${highlight(displayQ, query)}</div>
        </div>
        <button class="log-toggle-btn" title="展開回答">
          <span class="material-symbols-outlined">expand_more</span>
        </button>
      </div>
      <div class="log-meta-row">
        <span class="log-ts-chip"><span class="material-symbols-outlined" style="font-size:13px">schedule</span>${ts}</span>
        <span class="log-dur-chip"><span class="material-symbols-outlined" style="font-size:13px">timer</span>${dur}</span>
        <span class="log-lang-chip">${langBadge}</span>
        ${sources.length ? `<span class="log-src-count">${sources.length} ${currentLang === 'zh-TW' ? '個來源' : 'sources'}</span>` : ''}
      </div>
      <div class="log-body">
        <div class="log-body-inner">
          <div class="log-answer md-content">${answerHtml}</div>
          ${srcRows ? `<div class="log-sources-title">${currentLang === 'zh-TW' ? (isMitre ? '參考依據' : '參考來源') : 'References'}</div><div class="log-sources-row">${srcRows}</div>` : ''}
        </div>
      </div>
    </div>`;
  } else {
    const iocs = log.iocs || [];
    const ttps = log.ttps || [];
    const zh = currentLang === 'zh-TW';

    // Platform colour mapping
    const platColors = {
      sigma:   { cls: 'plat-sigma',   label: 'Sigma' },
      yara:    { cls: 'plat-yara',    label: 'YARA' },
      kql:     { cls: 'plat-kql',     label: 'KQL' },
      spl:     { cls: 'plat-spl',     label: 'SPL' },
      elastic: { cls: 'plat-elastic', label: 'Elastic' },
      qradar:  { cls: 'plat-qradar',  label: 'QRadar' },
    };
    const platKey = (log.platform || '').toLowerCase();
    const platInfo = platColors[platKey] || { cls: 'plat-generic', label: log.platform || '—' };

    const iocHtml = iocs.map(v =>
      `<span class="chip-badge chip-blue log-ioc-chip"><span class="material-symbols-outlined" style="font-size:10px;vertical-align:middle;margin-right:2px">tag</span>${highlight(escHtml(v), query)}</span>`
    ).join('');
    const ttpHtml = ttps.map(v =>
      `<span class="chip-badge chip-orange">${highlight(escHtml(v), query)}</span>`
    ).join('');

    // Extract plain-text summary (non-code lines) and code block separately
    const raw = log.result || '';
    // Split result into narrative and code blocks for distinct rendering
    const codeBlockRe = /```[\w]*\n([\s\S]*?)```/g;
    let narrative = raw.replace(codeBlockRe, '').replace(/\n{3,}/g, '\n\n').trim();
    const codeBlocks = [];
    let m;
    const re2 = /```([\w]*)\n([\s\S]*?)```/g;
    while ((m = re2.exec(raw)) !== null) {
      codeBlocks.push({ lang: m[1] || 'yaml', code: m[2].trimEnd() });
    }
    const narrativeHtml = narrative ? `<div class="hunt-narrative md-body">${marked.parse(narrative)}</div>` : '';
    const codeHtml = codeBlocks.map(b => `
      <div class="hunt-rule-block">
        <div class="hunt-rule-hdr">
          <span class="hunt-rule-lang">${escHtml(b.lang.toUpperCase() || 'RULE')}</span>
          <button class="hunt-copy-btn" data-copy="${escHtml(b.code)}" title="${zh ? '複製' : 'Copy'}">⎘</button>
        </div>
        <pre class="hunt-rule-pre"><code class="language-${escHtml(b.lang || 'yaml')}">${escHtml(b.code)}</code></pre>
      </div>`).join('');

    const contextPreview = log.context ? log.context.substring(0, 70) + (log.context.length > 70 ? '…' : '') : '';

    return `<div class="log-card hunt-log-card" data-idx="${i}">
      <div class="log-card-top">
        <div class="log-top-left">
          <span class="log-type-icon hunt"><span class="material-symbols-outlined">manage_search</span></span>
          <div class="log-q">
            <span class="hunt-plat-badge ${platInfo.cls}">${highlight(platInfo.label, query)}</span>
            ${contextPreview ? `<span class="hunt-context-preview">${highlight(escHtml(contextPreview), query)}</span>` : ''}
          </div>
        </div>
        <button class="log-toggle-btn" title="${zh ? '展開規則' : 'Expand rule'}">
          <span class="material-symbols-outlined">expand_more</span>
        </button>
      </div>
      <div class="log-meta-row">
        <span class="log-ts-chip"><span class="material-symbols-outlined" style="font-size:13px">schedule</span>${ts}</span>
        <span class="log-dur-chip"><span class="material-symbols-outlined" style="font-size:13px">timer</span>${dur}</span>
        ${iocs.length ? `<span class="log-ioc-count"><span class="material-symbols-outlined" style="font-size:11px">tag</span> ${iocs.length} IOC</span>` : ''}
        ${ttps.length ? `<span class="log-ttp-count"><span class="material-symbols-outlined" style="font-size:11px">shield</span> ${ttps.length} TTP</span>` : ''}
      </div>
      <div class="log-body">
        <div class="log-body-inner">
          ${iocs.length ? `
            <div class="hunt-section-label"><span class="material-symbols-outlined">tag</span> IOC</div>
            <div class="log-chips-row hunt-ioc-row">${iocHtml}</div>` : ''}
          ${ttps.length ? `
            <div class="hunt-section-label"><span class="material-symbols-outlined">shield</span> ATT&amp;CK TTP</div>
            <div class="log-chips-row">${ttpHtml}</div>` : ''}
          ${log.context ? `
            <div class="hunt-section-label"><span class="material-symbols-outlined">info</span> ${zh ? '背景說明' : 'Context'}</div>
            <div class="hunt-context-box">${escHtml(log.context)}</div>` : ''}
          <div class="hunt-section-label"><span class="material-symbols-outlined">code</span> ${zh ? '產生的規則' : 'Generated Rule'}</div>
          ${narrativeHtml}${codeHtml || `<div class="md-body">${marked.parse(raw)}</div>`}
        </div>
      </div>
    </div>`;
  }
}

// Tab switch
document.querySelectorAll('.logs-tab-btn').forEach(btn =>
  btn.addEventListener('click', () => loadLogs(btn.dataset.log)));

// Search
const _logsSearchEl = $('logs-search');
const _logsClearBtn = $('logs-search-clear');
if (_logsSearchEl) {
  let _searchTimer;
  _logsSearchEl.addEventListener('input', () => {
    const q = _logsSearchEl.value;
    _logsClearBtn && _logsClearBtn.classList.toggle('hidden', !q);
    clearTimeout(_searchTimer);
    _searchTimer = setTimeout(() => renderFilteredLogs(q), 200);
  });
}
if (_logsClearBtn) {
  _logsClearBtn.addEventListener('click', () => {
    _logsSearchEl.value = '';
    _logsClearBtn.classList.add('hidden');
    renderFilteredLogs('');
    _logsSearchEl.focus();
  });
}

// ── Ingest ────────────────────────────────────────────
$('btn-ingest').addEventListener('click', async () => {
  const query = $('ingest-query').value.trim();
  if (!query) return;
  try {
    const data = await apiFetch('/api/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query }),
    });
    $('ingest-result').innerHTML = `
      <div class="status-card">
        <div class="count">${data.ingested ?? 0}</div>
        <div class="label">${t('docs_ingested')} <strong>${escHtml(data.query)}</strong></div>
      </div>`;
  } catch {
    $('ingest-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_ingest')}</div>`;
  }
});
$('ingest-query').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-ingest').click(); });
