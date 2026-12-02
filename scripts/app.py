import base64
import collections
import html
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import pandas as pd
import streamlit as st

# --- 基础配置 ---
REGULAR_CMD = sys.executable
BENCHMARK_CMD = [
    sys.executable,
    "-m",
    "kernprof",
    "-o",
    "/tmp/line_profiler.lprof",
    "-lvr",
    "-u",
    "1e-3",
    "-z",
]
BASE_DIR = Path(__file__).parent.absolute()
LOGO_PATH = BASE_DIR / "../docs/cn/img/logo.png"
if not LOGO_PATH.exists():
    LOGO_PATH = None
LIAN_PATH = os.path.join(os.path.dirname(BASE_DIR), "src/lian/main.py")
DEFAULT_WORKSPACE = "/tmp/lian_workspace"

# 真实 CLI 语言标识 -> 展示标签
SUPPORTED_LANGUAGES = {
    "python": "Python",
    "c": "C",
    "cpp": "C++",
    "java": "Java",
    "javascript": "JavaScript",
    "typescript": "TypeScript",
    "go": "Go",
    "php": "PHP",
    "abc": "ArkTS / ABC",
    "llvm": "LLVM IR",
    "csharp": "C# (dev)",
    "ruby": "Ruby (dev)",
    "smali": "Smali (dev)",
}

ANALYSIS_COMMANDS = {
    "run": "完整分析（含污点）",
    "semantic": "语义分析",
    "lang": "仅生成 GIR",
    "taint": "独立污点分析",
}

STAGE_LABELS = {
    "frontend": "前端 GIR",
    "semantic_p1": "P1 基础语义",
    "semantic_p2": "P2 过程内摘要",
    "semantic_p3": "P3 全局语义",
    "state_flow_p2_dot": "SFG P2 流图",
    "state_flow_p3_dot": "SFG P3 流图",
    "taint": "污点结果",
}

IGNORED_EXTENSIONS = (".log", ".indexing")
TXT_EXTENSIONS = (".txt", ".dot")
IGNORED_DIRS = ("externs", "src")
SORTED_DIRS = (
    "frontend",
    "semantic_p1",
    "semantic_p2",
    "semantic_p3",
    "state_flow_p2_dot",
    "state_flow_p3_dot",
    "taint",
)

MAX_DISPLAY_LINES = 60
UPDATE_FREQ = 10
DATAFRAME_HEIGHT = 560
MAX_INLINE_DOT_BYTES = 200 * 1024


@dataclass
class ReturnStatus:
    status: str
    message: str


def format_file_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.2f} MB"


class Render:
    def __init__(self) -> None:
        self.workspace = st.session_state.get("workspace_input", DEFAULT_WORKSPACE)
        self.in_path = ""
        self.sub_command = "run"
        self.lang = []
        self.cores = 1
        self.enable_p2 = False
        self.basic_semantics = False
        self.enable_context_budget = False
        self.force = False
        self.debug = False
        self.output_graph = False
        self.complete_graph = False
        self.print_stmts = False
        self.incremental = False
        self.nomock = True
        self.event_handlers = ""
        self.default_settings = ""
        self.additional_settings = ""
        self.benchmark = False

    @staticmethod
    def is_ignored_file(filename: str) -> bool:
        return filename.endswith(IGNORED_EXTENSIONS)

    @staticmethod
    def is_ignored_dir(path: str) -> bool:
        norm = path.replace("\\", "/")
        for dir_name in IGNORED_DIRS:
            if (
                f"/{dir_name}/" in norm
                or norm.endswith(f"/{dir_name}")
                or norm.startswith(f"{dir_name}/")
                or norm == dir_name
            ):
                return True
        return False

    @staticmethod
    def _reset_result_selection():
        st.session_state["file_select"] = None
        st.session_state["results_search_box"] = ""

    def config_layout(self, page_title: str = "莲花代码分析 · LIAN"):
        st.set_page_config(
            layout="wide",
            page_title=page_title,
            page_icon=str(LOGO_PATH) if LOGO_PATH else None,
            initial_sidebar_state="expanded",
        )

    def config_css(self):
        st.markdown(
            """
            <style>
                :root {
                    --lian-accent: #0F766E;
                    --lian-accent-hover: #115E59;
                    --lian-accent-soft: #CCFBF1;
                    --lian-border: #E2E8F0;
                    --lian-surface: #FFFFFF;
                    --lian-bg-subtle: #F8FAFC;
                    --lian-ink: #0F172A;
                    --lian-muted: #64748B;
                }

                header[data-testid="stHeader"] {
                    background: transparent;
                }

                .block-container {
                    padding-top: 1.1rem;
                    padding-bottom: 2rem;
                    max-width: 1400px;
                }

                section[data-testid="stSidebar"] {
                    background-color: var(--lian-surface);
                    border-right: 1px solid var(--lian-border);
                }

                [data-testid="stSidebarHeader"] {
                    height: 1.9rem;
                    min-height: 1.9rem;
                    padding: 0.35rem 0.9rem 0 0.9rem;
                }

                [data-testid="stSidebarUserContent"] {
                    padding-top: 0.25rem;
                    padding-bottom: 0.75rem;
                }

                section[data-testid="stSidebar"] [data-testid="stVerticalBlock"] {
                    gap: 0.62rem;
                }

                section[data-testid="stSidebar"] hr {
                    margin: 0.45rem 0;
                    border-color: var(--lian-border);
                }

                section[data-testid="stMain"] [data-baseweb="input"],
                section[data-testid="stMain"] [data-baseweb="select"] > div {
                    background-color: var(--lian-surface);
                    border-color: #CBD5E1;
                    border-radius: 8px;
                }

                section[data-testid="stSidebar"] [data-baseweb="input"],
                section[data-testid="stSidebar"] [data-baseweb="select"] > div,
                section[data-testid="stSidebar"] [data-testid="stNumberInput"] [data-baseweb="base-input"] {
                    background-color: var(--lian-bg-subtle);
                    border: 1px solid #CBD5E1;
                    border-radius: 8px;
                }

                [data-baseweb="input"]:focus-within,
                [data-baseweb="select"] > div:focus-within,
                [data-testid="stNumberInput"] [data-baseweb="base-input"]:focus-within {
                    border-color: var(--lian-accent) !important;
                    box-shadow: 0 0 0 1px var(--lian-accent) !important;
                }

                [data-testid="stExpander"] {
                    background: var(--lian-surface);
                    border: 1px solid var(--lian-border);
                    border-radius: 10px;
                }

                section[data-testid="stMain"] div[data-testid="stVerticalBlockBorderWrapper"] {
                    background: var(--lian-surface);
                    border-color: var(--lian-border);
                    border-radius: 12px;
                    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
                }

                .lian-subtle-hr {
                    border: none;
                    border-top: 1px solid var(--lian-border);
                    margin: 0.35rem 0 0.7rem 0;
                }

                section[data-testid="stSidebar"] .stButton button[kind="primary"] {
                    background-color: var(--lian-accent);
                    border-color: var(--lian-accent);
                }

                section[data-testid="stSidebar"] .stButton button[kind="primary"]:hover {
                    background-color: var(--lian-accent-hover);
                    border-color: var(--lian-accent-hover);
                }

                section[data-testid="stSidebar"] .stButton button[kind="secondary"]:disabled {
                    opacity: 0.72;
                    color: #64748B;
                    background-color: #F1F5F9;
                    border-color: #CBD5E1;
                }

                .lian-sidebar-kicker {
                    font-size: 0.78rem;
                    font-weight: 700;
                    letter-spacing: 0.04em;
                    color: var(--lian-muted);
                    margin: 0 0 0.45rem 0;
                }

                .lian-group-label {
                    font-size: 0.85rem;
                    font-weight: 600;
                    color: var(--lian-ink);
                    margin: 0.5rem 0 0.25rem 0;
                }

                .stTabs [data-baseweb="tab-list"],
                div[role="radiogroup"] {
                    flex-wrap: wrap;
                    gap: 0.35rem;
                }

                pre code {
                    white-space: pre-wrap !important;
                    word-break: break-word !important;
                }

                .lian-topbar {
                    display: flex;
                    align-items: center;
                    justify-content: space-between;
                    gap: 1rem;
                    padding: 0.9rem 1.2rem;
                    margin-bottom: 1rem;
                    background: var(--lian-surface);
                    border: 1px solid var(--lian-border);
                    border-left: 4px solid var(--lian-accent);
                    border-radius: 10px;
                    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
                }

                .lian-topbar-left {
                    display: flex;
                    align-items: center;
                    gap: 0.85rem;
                }

                .lian-logo-box {
                    width: 40px;
                    height: 40px;
                    border-radius: 9px;
                    background: #F0FDFA;
                    border: 1px solid #CCFBF1;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    flex-shrink: 0;
                }

                .lian-title-row {
                    display: flex;
                    align-items: center;
                    gap: 0.5rem;
                    flex-wrap: wrap;
                }

                .lian-topbar-title {
                    font-size: 1.4rem;
                    font-weight: 700;
                    color: var(--lian-ink);
                    letter-spacing: -0.015em;
                    line-height: 1.2;
                }

                .lian-tag {
                    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
                    font-size: 0.7rem;
                    font-weight: 600;
                    color: var(--lian-accent);
                    background: #F0FDFA;
                    border: 1px solid #99F6E4;
                    padding: 0.1rem 0.42rem;
                    border-radius: 5px;
                }

                .lian-topbar-sub {
                    margin: 0.2rem 0 0 0;
                    font-size: 0.84rem;
                    color: var(--lian-muted);
                }

                .lian-badge {
                    display: inline-flex;
                    align-items: center;
                    gap: 0.45rem;
                    padding: 0.28rem 0.72rem;
                    border-radius: 999px;
                    font-size: 0.78rem;
                    font-weight: 600;
                    border: 1px solid transparent;
                    white-space: nowrap;
                }

                .lian-dot {
                    width: 7px;
                    height: 7px;
                    border-radius: 50%;
                    display: inline-block;
                }

                .lian-badge-ready {
                    background: #F1F5F9;
                    color: #334155;
                    border-color: #CBD5E1;
                }
                .lian-badge-ready .lian-dot { background: #64748B; }

                .lian-badge-running {
                    background: #FEF3C7;
                    color: #92400E;
                    border-color: #FCD34D;
                }
                .lian-badge-running .lian-dot { background: #D97706; }

                .lian-badge-success {
                    background: #ECFDF5;
                    color: #065F46;
                    border-color: #6EE7B7;
                }
                .lian-badge-success .lian-dot { background: #059669; }

                .lian-badge-error {
                    background: #FEF2F2;
                    color: #991B1B;
                    border-color: #FECACA;
                }
                .lian-badge-error .lian-dot { background: #DC2626; }

                .lian-section-header {
                    display: flex;
                    align-items: center;
                    justify-content: space-between;
                    flex-wrap: wrap;
                    gap: 0.5rem;
                    margin: 0.25rem 0 0.7rem 0;
                }

                .lian-section-title {
                    font-size: 1.05rem;
                    font-weight: 650;
                    color: var(--lian-ink);
                }

                .lian-ws-chip {
                    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
                    font-size: 0.76rem;
                    color: var(--lian-muted);
                    background: var(--lian-surface);
                    border: 1px solid var(--lian-border);
                    border-radius: 6px;
                    padding: 0.18rem 0.55rem;
                }

                .lian-metric-card {
                    background: var(--lian-surface);
                    border: 1px solid var(--lian-border);
                    border-radius: 10px;
                    padding: 0.72rem 0.95rem;
                    margin-bottom: 0.75rem;
                    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
                }

                .lian-metric-label {
                    font-size: 0.75rem;
                    color: var(--lian-muted);
                    margin-bottom: 0.22rem;
                }

                .lian-metric-value {
                    font-size: 1.24rem;
                    font-weight: 700;
                    color: var(--lian-ink);
                    font-variant-numeric: tabular-nums;
                    overflow: hidden;
                    text-overflow: ellipsis;
                    white-space: nowrap;
                }

                .lian-metric-value-muted {
                    color: #94A3B8;
                    font-weight: 600;
                }

                .lian-metric-value-accent {
                    color: var(--lian-accent);
                }

                .lian-path-hint {
                    font-size: 0.76rem;
                    margin: -0.35rem 0 0.55rem 0;
                    padding: 0.22rem 0.5rem;
                    border-radius: 6px;
                }

                .lian-path-ok {
                    background: #ECFDF5;
                    color: #065F46;
                }

                .lian-path-miss {
                    background: #FFFBEB;
                    color: #92400E;
                }

                .lian-path-bar {
                    display: flex;
                    align-items: center;
                    justify-content: space-between;
                    flex-wrap: wrap;
                    gap: 0.5rem;
                    background: var(--lian-bg-subtle);
                    border: 1px solid var(--lian-border);
                    border-radius: 8px;
                    padding: 0.48rem 0.85rem;
                    margin: 0.35rem 0 0.65rem 0;
                    font-size: 0.82rem;
                    color: var(--lian-ink);
                }

                .lian-path-bar code {
                    background: #E2E8F0;
                    color: var(--lian-ink);
                    padding: 0.14rem 0.45rem;
                    border-radius: 5px;
                    font-size: 0.8rem;
                }

                .lian-empty-card {
                    background: var(--lian-surface);
                    border: 1px solid var(--lian-border);
                    border-radius: 12px;
                    padding: 1.25rem 1.35rem;
                    margin-top: 0.35rem;
                    color: var(--lian-ink);
                }

                .lian-empty-head {
                    font-size: 0.98rem;
                    font-weight: 650;
                    margin-bottom: 0.3rem;
                }

                .lian-empty-sub {
                    font-size: 0.83rem;
                    color: var(--lian-muted);
                    margin-bottom: 0.9rem;
                }

                .lian-step-grid {
                    display: grid;
                    grid-template-columns: repeat(3, minmax(0, 1fr));
                    gap: 0.75rem;
                }

                .lian-step-item {
                    background: var(--lian-bg-subtle);
                    border: 1px solid var(--lian-border);
                    border-radius: 8px;
                    padding: 0.7rem 0.8rem;
                    font-size: 0.82rem;
                    color: #334155;
                    line-height: 1.5;
                }

                .lian-step-num {
                    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
                    font-size: 0.72rem;
                    font-weight: 700;
                    color: var(--lian-accent);
                    margin-bottom: 0.25rem;
                }

                .lian-list-caption {
                    font-size: 0.82rem;
                    color: var(--lian-muted);
                    margin: 0.15rem 0 0.45rem 0;
                }
            </style>
            """,
            unsafe_allow_html=True,
        )

    def _current_status_badge(self) -> tuple[str, str]:
        if st.session_state.get("is_running", False):
            return ("lian-badge-running", "分析中")
        result_status = st.session_state.get("result_status")
        if result_status is not None:
            if result_status.status == "success":
                elapsed = st.session_state.get("elapsed_seconds")
                suffix = f" · {elapsed:.1f}s" if elapsed is not None else ""
                return ("lian-badge-success", f"已完成{suffix}")
            return ("lian-badge-error", "需检查")
        return ("lian-badge-ready", "就绪")

    def config_title(self):
        badge_cls, badge_text = self._current_status_badge()
        logo_html = ""
        if LOGO_PATH:
            with open(LOGO_PATH, "rb") as f:
                img_b64 = base64.b64encode(f.read()).decode()
            logo_html = (
                '<div class="lian-logo-box">'
                f'<img src="data:image/png;base64,{img_b64}" style="height:26px;width:auto;" />'
                "</div>"
            )
        hero_html = f"""
        <div class="lian-topbar">
            <div class="lian-topbar-left">
                {logo_html}
                <div>
                    <div class="lian-title-row">
                        <span class="lian-topbar-title">莲花代码分析</span>
                        <span class="lian-tag">LIAN</span>
                    </div>
                    <p class="lian-topbar-sub">多语言 GIR 前端解析、阶段语义建模与数据流/污点分析工作台</p>
                </div>
            </div>
            <span class="lian-badge {badge_cls}"><span class="lian-dot"></span>{html.escape(badge_text)}</span>
        </div>
        """
        st.markdown(hero_html, unsafe_allow_html=True)

    def build_sidebar(self) -> bool:
        from_btn_flag = False
        max_cores = max(1, os.cpu_count() or 1)
        with st.sidebar:
            is_running = st.session_state.get("is_running", False)

            st.markdown('<div class="lian-sidebar-kicker">分析配置</div>', unsafe_allow_html=True)
            col_run, col_stop = st.columns(2)
            with col_run:
                run_clicked = st.button(
                    "开始分析",
                    icon=":material/play_arrow:",
                    type="primary",
                    width="stretch",
                    disabled=is_running,
                )
            with col_stop:
                stop_clicked = st.button(
                    "停止",
                    icon=":material/stop:",
                    type="secondary",
                    width="stretch",
                    disabled=not is_running,
                )

            if stop_clicked:
                proc = st.session_state.pop("process", None)
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                st.session_state.is_running = False
                st.session_state.result_status = ReturnStatus(
                    "error", "分析已被用户手动停止。"
                )
                st.rerun()

            st.divider()

            self.sub_command = st.radio(
                "分析模式",
                options=list(ANALYSIS_COMMANDS.keys()),
                format_func=lambda k: ANALYSIS_COMMANDS[k],
                disabled=is_running,
            )

            self.lang = st.multiselect(
                "目标语言",
                options=list(SUPPORTED_LANGUAGES.keys()),
                default=[],
                format_func=lambda k: SUPPORTED_LANGUAGES[k],
                placeholder="选择目标语言（可多选）",
                help="对应 CLI 参数 -l（支持多种语言）",
                key="lang_sidebar",
                disabled=is_running,
            )

            in_path_input = st.text_input(
                "待分析路径",
                value=self.in_path,
                placeholder="/path/to/repo 或 file.py",
                help="要扫描的代码文件或仓库目录，支持 ~/ 展开",
                width="stretch",
                disabled=is_running,
            ).strip()
            if in_path_input.startswith("~"):
                in_path_input = os.path.expanduser(in_path_input)
            self.in_path = in_path_input

            if self.in_path:
                if os.path.isdir(self.in_path):
                    st.markdown(
                        f'<div class="lian-path-hint lian-path-ok">已识别目录：{html.escape(os.path.basename(self.in_path.rstrip("/")) or self.in_path)}</div>',
                        unsafe_allow_html=True,
                    )
                elif os.path.isfile(self.in_path):
                    st.markdown(
                        f'<div class="lian-path-hint lian-path-ok">已识别文件：{html.escape(os.path.basename(self.in_path))}</div>',
                        unsafe_allow_html=True,
                    )
                else:
                    st.markdown(
                        '<div class="lian-path-hint lian-path-miss">当前路径在本机尚未找到</div>',
                        unsafe_allow_html=True,
                    )

            self.workspace = st.text_input(
                "工作空间路径",
                key="workspace_input",
                placeholder=DEFAULT_WORKSPACE,
                help="对应 CLI 参数 -w，分析产物输出根目录",
                width="stretch",
                disabled=is_running,
            ).strip() or DEFAULT_WORKSPACE

            self.cores = int(
                st.number_input(
                    "并行核数",
                    min_value=1,
                    max_value=max_cores,
                    value=min(4, max_cores) if max_cores > 1 else 1,
                    step=1,
                    help="前端 GIR 并行解析工作进程数 (-c)",
                    disabled=is_running,
                )
            )

            st.markdown('<div class="lian-group-label">常用开关</div>', unsafe_allow_html=True)
            self.force = st.checkbox(
                "强制重写工作区",
                value=False,
                help="对应 CLI 参数 -f / --force",
                disabled=is_running,
            )
            self.enable_p2 = st.checkbox(
                "启用二阶段摘要分析",
                value=False,
                help="对应 CLI 参数 --enable-p2",
                disabled=is_running,
            )
            self.nomock = st.checkbox(
                "禁用外部假文件",
                value=True,
                help="对应 CLI 参数 --nomock",
                disabled=is_running,
            )

            with st.expander("高级选项", expanded=False, icon=":material/tune:"):
                self.basic_semantics = st.checkbox(
                    "仅基础语义分析",
                    value=False,
                    help="对应 CLI 参数 --basic-semantics",
                    disabled=is_running,
                )
                self.enable_context_budget = st.checkbox(
                    "启用上下文预算",
                    value=False,
                    help="对应 CLI 参数 --enable-context-budget",
                    disabled=is_running,
                )
                self.debug = st.checkbox(
                    "输出调试日志",
                    value=False,
                    help="对应 CLI 参数 -d / --debug",
                    disabled=is_running,
                )
                self.output_graph = st.checkbox(
                    "导出 SFG 流图",
                    value=False,
                    help="对应 CLI 参数 --graph",
                    disabled=is_running,
                )
                self.complete_graph = st.checkbox(
                    "导出完整 SFG 节点",
                    value=False,
                    help="对应 CLI 参数 --complete-graph",
                    disabled=is_running,
                )
                self.print_stmts = st.checkbox(
                    "打印展开后 GIR 语句",
                    value=False,
                    help="对应 CLI 参数 -p / --print_stmts",
                    disabled=is_running,
                )
                self.incremental = st.checkbox(
                    "增量分析模式",
                    value=False,
                    help="对应 CLI 参数 -inc / --incremental",
                    disabled=is_running,
                )
                self.benchmark = st.checkbox(
                    "性能采样 Benchmark",
                    value=False,
                    help="对应 CLI 参数 --benchmark",
                    disabled=is_running,
                )
                self.event_handlers = st.text_input(
                    "事件处理器",
                    value="",
                    placeholder="自定义事件处理器目录或路径",
                    help="对应 CLI 参数 -e",
                    disabled=is_running,
                ).strip()
                self.default_settings = st.text_input(
                    "默认配置目录",
                    value="",
                    placeholder="覆盖默认语义规则配置目录",
                    help="对应 CLI 参数 --default-settings",
                    disabled=is_running,
                ).strip()
                self.additional_settings = st.text_input(
                    "额外配置目录",
                    value="",
                    placeholder="追加规则与建模配置目录",
                    help="对应 CLI 参数 --additional-settings",
                    disabled=is_running,
                ).strip()

            if run_clicked:
                if not self.lang:
                    st.warning("请先选择至少一种目标语言。")
                elif not self.in_path:
                    st.warning("请先填写待分析代码路径。")
                else:
                    cmd_list = self.build_command()
                    st.session_state.last_cmd = cmd_list
                    st.session_state.is_running = True
                    st.session_state.pop("resolved_workspace", None)
                    from_btn_flag = True
                    st.rerun()

            st.divider()
            st.caption(
                "源码：[Gitee](https://gitee.com/fdu-ssr/lian) · "
                "[GitHub](https://github.com/yang-guangliang/lian)  \n"
                "维护：[复旦大学系统安全与可靠性研究组](https://gitee.com/fdu-ssr/)"
            )

        return from_btn_flag

    def build_command(self) -> list[str]:
        if self.benchmark:
            cmd = list(BENCHMARK_CMD)
        else:
            cmd = [REGULAR_CMD]

        cmd.extend([LIAN_PATH, self.sub_command])

        if self.lang:
            cmd.extend(["-l", ",".join(self.lang)])

        if self.cores > 1:
            cmd.extend(["-c", str(self.cores)])

        flags = (
            ("-f", self.force),
            ("--enable-p2", self.enable_p2),
            ("--basic-semantics", self.basic_semantics),
            ("--enable-context-budget", self.enable_context_budget),
            ("-d", self.debug),
            ("-p", self.print_stmts),
            ("-inc", self.incremental),
            ("--nomock", self.nomock),
            ("--graph", self.output_graph),
            ("--complete-graph", self.complete_graph),
            ("--benchmark", self.benchmark),
        )
        for flag, enabled in flags:
            if enabled:
                cmd.append(flag)

        if self.workspace:
            cmd.extend(["-w", self.workspace])

        for flag, val in (
            ("-e", self.event_handlers),
            ("--default-settings", self.default_settings),
            ("--additional-settings", self.additional_settings),
        ):
            if val:
                cmd.extend([flag, val])

        cmd.append(self.in_path)
        return cmd

    def display_running_result(self, result_status: ReturnStatus, component=st):
        if result_status is None:
            return
        if result_status.status == "success":
            component.success(result_status.message)
        else:
            component.error(result_status.message)

    def create_log_container_with_result(self, from_btn_flag: bool = False):
        """执行命令并保存日志与状态到 session_state"""
        if not st.session_state.get("is_running", False):
            if not from_btn_flag:
                self.display_running_result(st.session_state.get("result_status"))

                if st.session_state.get("full_log"):
                    log_lines = st.session_state.full_log.splitlines()
                    recent_lines = log_lines[-MAX_DISPLAY_LINES:]
                    header = (
                        f"执行日志（最近 {len(recent_lines)} / 共 {len(log_lines)} 行）"
                    )
                    with st.expander(
                        header,
                        expanded=st.session_state.expander_open,
                        icon=":material/article:",
                    ):
                        st.code("\n".join(recent_lines), language="bash")
                        st.download_button(
                            label="下载完整日志",
                            icon=":material/download:",
                            data=st.session_state.full_log.encode("utf-8"),
                            file_name="lian_analysis_log.txt",
                            mime="text/plain",
                        )
            return

        st.markdown('<div class="lian-section-title">执行日志</div>', unsafe_allow_html=True)
        status_box = st.empty()
        status_box.info("正在准备分析环境...")

        full_log_content = []
        log_buffer = collections.deque(maxlen=MAX_DISPLAY_LINES)
        line_counter = 0
        result_status = None
        start_ts = time.perf_counter()

        expander_entered = False
        with st.expander(
            f"实时日志流（最近 {MAX_DISPLAY_LINES} 行）",
            expanded=st.session_state.expander_open,
            icon=":material/article:",
        ):
            expander_entered = True
            log_placeholder = st.empty()

            try:
                status_box.info("正在启动 LIAN 分析引擎...")
                process = subprocess.Popen(
                    st.session_state.last_cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    encoding="utf-8",
                    errors="replace",
                )
                st.session_state.process = process

                while True:
                    line = process.stdout.readline()
                    if not line and process.poll() is not None:
                        break
                    if not line:
                        continue

                    line = line.rstrip()
                    if line.startswith(("The workspace directory :", "<Workspace directory> :")):
                        resolved_ws = line.split(":", 1)[1].strip()
                        if resolved_ws:
                            st.session_state["resolved_workspace"] = resolved_ws

                    full_log_content.append(line)
                    log_buffer.append(line)

                    if "######" in line:
                        status_box.info(line)

                    line_counter += 1
                    if line_counter % UPDATE_FREQ == 0:
                        log_placeholder.code("\n".join(log_buffer), language="bash")

                log_placeholder.code("\n".join(log_buffer), language="bash")
                return_code = process.wait()
                elapsed = time.perf_counter() - start_ts
                st.session_state["elapsed_seconds"] = elapsed

                if return_code == 0:
                    result_status = ReturnStatus(
                        "success", f"分析完成（耗时 {elapsed:.1f}s）"
                    )
                else:
                    result_status = ReturnStatus(
                        "error",
                        f"分析异常退出（退出码 {return_code}，耗时 {elapsed:.1f}s）",
                    )
            except OSError as e:
                st.session_state["elapsed_seconds"] = time.perf_counter() - start_ts
                result_status = ReturnStatus("error", f"进程启动失败：{e}")
            finally:
                st.session_state.pop("process", None)

            st.session_state.full_log = "\n".join(full_log_content)

        st.session_state.expander_open = expander_entered
        st.session_state.is_running = False
        st.session_state.result_status = result_status
        st.rerun()

    @staticmethod
    def read_dataframe(file_path: Path) -> pd.DataFrame:
        return pd.read_feather(file_path)

    @staticmethod
    def _classify_artifact_type(file_path: Path) -> str:
        suffix = file_path.suffix.lower()
        if suffix == ".dot":
            return "Graphviz 流图"
        if suffix == ".txt":
            return "文本文件"
        if suffix == ".json":
            return "JSON 数据"
        return "Feather 数据表"

    def _resolve_active_workspace(self) -> Path:
        resolved = st.session_state.get("resolved_workspace")
        if resolved and os.path.isdir(resolved):
            resolved_path = Path(resolved)
            try:
                if Path(self.workspace).resolve() in (
                    resolved_path.resolve(),
                    resolved_path.resolve().parent,
                ):
                    return resolved_path
            except OSError:
                return resolved_path

        ws_path = Path(self.workspace)
        nested = ws_path / "lian_workspace"
        if ws_path.exists() and nested.is_dir():
            has_direct_artifacts = any(
                (ws_path / d).is_dir() for d in SORTED_DIRS
            )
            if not has_direct_artifacts:
                return nested
        return ws_path

    def render_dataframe_with_search(self, df: pd.DataFrame, file_path: Path, key_suffix: str):
        """渲染支持字面量/正则过滤与 CSV 导出的 DataFrame"""
        with st.expander("数据检索、列过滤与导出", expanded=False, icon=":material/search:"):
            col1, col2, col3 = st.columns([2, 3, 1], vertical_alignment="bottom")
            with col1:
                search_cols = st.multiselect(
                    "检索列（留空全选）",
                    options=df.columns.tolist(),
                    default=[],
                    placeholder="选择要检索的列...",
                    key=f"cols_{key_suffix}",
                )
            with col2:
                search_term = st.text_input(
                    "关键词（支持 [0] / %vv 等字面量）",
                    placeholder="输入过滤关键词...",
                    key=f"search_{key_suffix}",
                )
            with col3:
                use_regex = st.checkbox(
                    "正则匹配",
                    value=False,
                    key=f"regex_{key_suffix}",
                    help="默认按字面量匹配，防止 GIR 中括号等符号触发正则语法错误",
                )

        display_df = df
        if search_term:
            target_cols = search_cols if search_cols else df.columns
            regex_ok = True
            if use_regex:
                try:
                    re.compile(search_term)
                except re.error as err:
                    st.warning(f"正则表达式无效：{err}")
                    regex_ok = False

            if regex_ok:
                mask = pd.Series(False, index=df.index)
                for col in target_cols:
                    mask |= (
                        df[col]
                        .astype(str)
                        .str.contains(search_term, case=False, na=False, regex=use_regex)
                    )
                display_df = df[mask]
                st.caption(
                    f"命中 **{len(display_df)}** / {len(df)} 行（共 {len(df.columns)} 列）"
                )

        st.dataframe(display_df, width="stretch", height=DATAFRAME_HEIGHT)

        dl_col1, _ = st.columns([1, 4])
        with dl_col1:
            st.download_button(
                label="导出当前表 CSV",
                icon=":material/download:",
                data=display_df.to_csv(index=False).encode("utf-8"),
                file_name=f"{file_path.name}.csv",
                mime="text/csv",
                key=f"csv_{key_suffix}",
                width="stretch",
            )

    def _read_text_file(self, file_path: Path) -> str | None:
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError as e:
            st.error(f"无法读取文件：{e}")
            return None

    def display_as_text(self, file_path: Path, key_suffix: str):
        content = self._read_text_file(file_path)
        if content is None:
            return
        st.code(content, language="text")
        st.download_button(
            label="下载文本文件",
            icon=":material/download:",
            data=content.encode("utf-8"),
            file_name=file_path.name,
            mime="text/plain",
            key=f"txt_{key_suffix}",
        )

    def display_dot_file(self, file_path: Path, key_suffix: str):
        content = self._read_text_file(file_path)
        if content is None:
            return

        file_size = file_path.stat().st_size
        default_view = "DOT 源码" if file_size > MAX_INLINE_DOT_BYTES else "图表预览"
        view_mode = st.radio(
            "SFG 视图模式",
            options=["图表预览", "DOT 源码"],
            index=0 if default_view == "图表预览" else 1,
            horizontal=True,
            key=f"dot_view_{key_suffix}",
        )
        if view_mode == "图表预览":
            if file_size > MAX_INLINE_DOT_BYTES:
                st.warning(
                    f"该 `.dot` 文件较大（{format_file_size(file_size)}），浏览器渲染可能较慢。"
                )
            st.graphviz_chart(content, width="stretch")
        else:
            st.code(content, language="dot")

        st.download_button(
            label="下载 DOT 文件",
            icon=":material/download:",
            data=content.encode("utf-8"),
            file_name=file_path.name,
            mime="text/vnd.graphviz",
            key=f"dot_dl_{key_suffix}",
        )

    def _render_kpi_strip(
        self,
        dir_count: int,
        total_files: int,
        current_dir_files: int,
        file_detail: str,
    ):
        cols = st.columns(4)
        detail_cls = (
            "lian-metric-value-muted"
            if file_detail in ("未选择", "—")
            else "lian-metric-value-accent"
        )
        cards = (
            ("分析阶段数", str(dir_count), ""),
            ("产物总数", str(total_files), ""),
            ("当前阶段文件", str(current_dir_files), ""),
            ("当前预览详情", file_detail, detail_cls),
        )
        for col, (label, value, extra_cls) in zip(cols, cards):
            with col:
                val_cls = f"lian-metric-value {extra_cls}".strip()
                st.markdown(
                    f"""
                    <div class="lian-metric-card">
                        <div class="lian-metric-label">{html.escape(label)}</div>
                        <div class="{val_cls}" title="{html.escape(value)}">{html.escape(value)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    def _render_directory_overview(self, file_paths: list[Path], stage_label: str, stage_key: str):
        rows = []
        for path in sorted(file_paths, key=lambda p: p.name):
            stat = path.stat()
            rows.append(
                {
                    "产物文件": path.name,
                    "类型": self._classify_artifact_type(path),
                    "大小": format_file_size(stat.st_size),
                    "修改时间": time.strftime("%Y-%m-%d %H:%M", time.localtime(stat.st_mtime)),
                }
            )
        st.markdown(
            f'<div class="lian-list-caption">当前阶段 <strong>{html.escape(stage_label)}</strong> 共 {len(rows)} 个产物文件 — 点击任意行或使用上方下拉框即可预览：</div>',
            unsafe_allow_html=True,
        )
        table_height = min(DATAFRAME_HEIGHT, 38 + 35 * len(rows))
        event = st.dataframe(
            pd.DataFrame(rows),
            hide_index=True,
            width="stretch",
            height=table_height,
            on_select="rerun",
            selection_mode="single-row",
            column_config={
                "产物文件": st.column_config.TextColumn("产物文件", width="large"),
                "类型": st.column_config.TextColumn("类型", width="small"),
                "大小": st.column_config.TextColumn("大小", width="small"),
                "修改时间": st.column_config.TextColumn("修改时间", width="medium"),
            },
            key=f"overview_{stage_key}",
        )
        selected_rows = event.selection.rows if event and getattr(event, "selection", None) else []
        if selected_rows:
            idx = selected_rows[0]
            if 0 <= idx < len(rows):
                st.session_state["_pending_file_select"] = rows[idx]["产物文件"]
                st.rerun()

    def render_results(self):
        workspace_path = self._resolve_active_workspace()
        st.markdown(
            f"""
            <div class="lian-section-header">
                <span class="lian-section-title">分析结果浏览器</span>
                <span class="lian-ws-chip">工作区：{html.escape(str(workspace_path))}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if not workspace_path.exists():
            st.markdown(
                """
                <div class="lian-empty-card">
                    <div class="lian-empty-head">工作空间尚无分析产物</div>
                    <div class="lian-empty-sub">在左侧配置分析任务后点击「开始分析」，结果表与 SFG 流图将自动展示在此处。</div>
                    <div class="lian-step-grid">
                        <div class="lian-step-item">
                            <div class="lian-step-num">01 / 选择模式与语言</div>
                            指定分析命令（完整分析、语义或仅 GIR）并选择一种或多种目标语言。
                        </div>
                        <div class="lian-step-item">
                            <div class="lian-step-num">02 / 填写源码路径</div>
                            输入待扫描的仓库或单文件路径，按需开启 <code>--enable-p2</code> 或调整核数。
                        </div>
                        <div class="lian-step-item">
                            <div class="lian-step-num">03 / 交互式检索预览</div>
                            分析完成后可按阶段浏览 Feather 数据表、搜索字符或查看 SFG 流图。
                        </div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            return

        result_dirs_map = collections.defaultdict(list)
        search_query = st.session_state.get("results_search_box", "").strip().lower()

        for root, _, files in os.walk(workspace_path):
            current_root = Path(root)
            if self.is_ignored_dir(str(current_root)):
                continue
            for file in files:
                if self.is_ignored_file(file):
                    continue
                if not search_query or search_query in file.lower() or search_query in current_root.name.lower():
                    result_dirs_map[current_root].append(current_root / file)

        sorted_dirs = sorted(
            result_dirs_map.keys(),
            key=lambda d: (
                SORTED_DIRS.index(d.name) if d.name in SORTED_DIRS else float("inf"),
                d.name,
            ),
        )

        kpi_container = st.container()

        if not sorted_dirs:
            with kpi_container:
                self._render_kpi_strip(0, 0, 0, "—")
            with st.container(border=True):
                col_search, col_reset = st.columns([4.5, 1], vertical_alignment="bottom")
                with col_search:
                    st.text_input(
                        "过滤文件或目录",
                        placeholder="输入文件名或目录关键词...",
                        key="results_search_box",
                    )
                with col_reset:
                    st.button(
                        "重置",
                        icon=":material/refresh:",
                        on_click=self._reset_result_selection,
                        width="stretch",
                    )
                if search_query:
                    st.warning(f"未找到包含 `{search_query}` 的产物文件。")
                else:
                    st.info(f"工作空间 `{workspace_path}` 中暂无可展示的结果文件。")
            return

        tabs_map = {}
        tab_display = {}
        for d in sorted_dirs:
            rel = d.relative_to(workspace_path)
            tab_key = str(rel) if str(rel) != "." else workspace_path.name
            if tab_key in tabs_map:
                tab_key = f"{d.parent.name}/{d.name}"
            tabs_map[tab_key] = d
            count = len(result_dirs_map[d])
            friendly = STAGE_LABELS.get(tab_key, STAGE_LABELS.get(d.name, tab_key))
            tab_display[tab_key] = f"{friendly} ({count})"

        tab_keys = list(tabs_map.keys())
        total_files = sum(len(v) for v in result_dirs_map.values())
        if st.session_state.get("tab_selection") not in tab_keys:
            st.session_state["tab_selection"] = tab_keys[0]

        with st.container(border=True):
            if hasattr(st, "pills"):
                selected_tab = st.pills(
                    "分析阶段",
                    options=tab_keys,
                    format_func=lambda k: tab_display[k],
                    selection_mode="single",
                    key="tab_selection",
                )
                if selected_tab not in tabs_map:
                    selected_tab = tab_keys[0]
            else:
                selected_tab = st.radio(
                    "分析阶段",
                    options=tab_keys,
                    format_func=lambda k: tab_display[k],
                    horizontal=True,
                    key="tab_selection",
                )

            dir_path = tabs_map[selected_tab]
            dir_files = result_dirs_map[dir_path]
            files_with_names = {f.name: f for f in dir_files}
            file_names = sorted(files_with_names.keys())
            options_list = ["选择要预览的产物文件..."] + file_names
            pending_file = st.session_state.pop("_pending_file_select", None)
            if pending_file in options_list:
                st.session_state["file_select"] = pending_file
            elif st.session_state.get("file_select") not in options_list:
                st.session_state["file_select"] = (
                    options_list[1] if len(file_names) == 1 else options_list[0]
                )

            col_file, col_filter, col_reset = st.columns(
                [3.2, 2.2, 0.9], vertical_alignment="bottom"
            )
            with col_file:
                selected_file = st.selectbox(
                    f"产物文件（{len(file_names)} 个）",
                    options=options_list,
                    key="file_select",
                )
            with col_filter:
                st.text_input(
                    "过滤文件或目录",
                    placeholder="输入文件名或目录关键词...",
                    key="results_search_box",
                )
            with col_reset:
                st.button(
                    "重置",
                    icon=":material/refresh:",
                    on_click=self._reset_result_selection,
                    width="stretch",
                )

            st.markdown('<hr class="lian-subtle-hr" />', unsafe_allow_html=True)

            selected_path = files_with_names.get(selected_file)
            if not selected_path:
                with kpi_container:
                    self._render_kpi_strip(len(tab_keys), total_files, len(file_names), "未选择")
                self._render_directory_overview(dir_files, tab_display[selected_tab], selected_tab)
                return

            file_size_str = format_file_size(selected_path.stat().st_size)
            suffix = selected_path.suffix.lower()

            if suffix == ".dot":
                with kpi_container:
                    self._render_kpi_strip(len(tab_keys), total_files, len(file_names), f"DOT · {file_size_str}")
                self._render_file_path_bar(selected_path, file_size_str)
                self.display_dot_file(selected_path, f"{selected_tab}_{selected_path.name}")
            elif suffix in TXT_EXTENSIONS:
                with kpi_container:
                    self._render_kpi_strip(len(tab_keys), total_files, len(file_names), f"文本 · {file_size_str}")
                self._render_file_path_bar(selected_path, file_size_str)
                self.display_as_text(selected_path, f"{selected_tab}_{selected_path.name}")
            else:
                try:
                    df = self.read_dataframe(selected_path)
                    with kpi_container:
                        self._render_kpi_strip(
                            len(tab_keys),
                            total_files,
                            len(file_names),
                            f"{len(df):,} 行 × {len(df.columns)} 列",
                        )
                    self._render_file_path_bar(selected_path, file_size_str)
                    self.render_dataframe_with_search(df, selected_path, f"{selected_tab}_{selected_path.name}")
                except Exception:
                    with kpi_container:
                        self._render_kpi_strip(len(tab_keys), total_files, len(file_names), f"文本 · {file_size_str}")
                    self._render_file_path_bar(selected_path, file_size_str)
                    self.display_as_text(selected_path, f"{selected_tab}_{selected_path.name}")

    @staticmethod
    def _render_file_path_bar(file_path: Path, size_str: str):
        st.markdown(
            f"""
            <div class="lian-path-bar">
                <span><strong>文件路径：</strong><code>{html.escape(str(file_path))}</code></span>
                <span class="lian-badge lian-badge-ready">{html.escape(size_str)}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )


def main():
    render = Render()
    render.config_layout()
    render.config_css()

    if "expander_open" not in st.session_state:
        st.session_state.expander_open = False
    if "workspace_input" not in st.session_state:
        st.session_state.workspace_input = DEFAULT_WORKSPACE

    render.config_title()
    from_btn_flag = render.build_sidebar()

    preview_cmd = render.build_command()
    if st.session_state.get("last_cmd"):
        with st.expander("最近执行命令", expanded=False, icon=":material/terminal:"):
            st.code(" ".join(st.session_state.last_cmd), language="bash")
    elif render.lang and render.in_path:
        with st.expander("待执行命令预览", expanded=False, icon=":material/terminal:"):
            st.code(" ".join(preview_cmd), language="bash")

    render.create_log_container_with_result(from_btn_flag)
    render.render_results()


if __name__ == "__main__":
    main()
