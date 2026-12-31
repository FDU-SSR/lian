#!/usr/bin/env python3

import os
import sys
import argparse
import types
from lian.config import config, lang_config
from lian.util import util

class ArgsParser:
    def __init__(self):
        self.main_parser = argparse.ArgumentParser()
        self.options = self.obtain_default_options()

    def init(self):
        # Create the top-level parser
        subparsers = self.main_parser.add_subparsers(dest='sub_command')
        # Create the parser for the "lang" command
        parser_lang = subparsers.add_parser('lang', help="Parse code to General IR")
        parser_semantic = subparsers.add_parser('semantic', help='Perform semantic analysis')
        parser_security = subparsers.add_parser('taint', help='Conduct taint analysis')
        parser_run = subparsers.add_parser('run', help='Run end-to-end analysis')
        # Add the arguments to the main parser

        for parser in [parser_lang, parser_semantic, parser_security, parser_run]:
            parser.add_argument("--benchmark", action="store_true", help="Limit analysis to N files for benchmarking (N=config.MAX_BENCHMARK_FILES)")
            # parser.add_argument("-r", "--recursive", action="store_true",
            #                    help="Recursively search the input directory")
            if parser is parser_security:
                parser.add_argument('in_path', nargs='*', type=str, help='the input')
            else:
                parser.add_argument('in_path', nargs='+', type=str, help='the input')
            parser.add_argument("-q", "--quiet", action="store_true", help="Disable the verbose output")
            parser.add_argument('-w', "--workspace", default=config.DEFAULT_WORKSPACE, type=str, help='the workspace directory (default:lian_workspace)')
            parser.add_argument("-f", "--force", action="store_true", help="Enable the FORCE mode for rewritting the workspace directory")
            parser.add_argument("-d", "--debug", action="store_true", help="Enable the DEBUG mode")
            parser.add_argument("-i", "--included-headers", type=str, help="Specifying C-like Headers")
            parser.add_argument("-I", "--enable-header-preprocess", action="store_true", help="Deal with C-like Headers")
            parser.add_argument("-p", "--print-stmts", action="store_true", help="Print statements")
            parser.add_argument("-c", "--cores", default=1, type=int, help="Configure the available CPU cores")
            parser.add_argument("--android", action="store_true", help="Enable the Android analysis mode")
            parser.add_argument("-e", "--event-handlers", default=[], action='append', help="Config the event handlers dir")
            parser.add_argument('-l', "--lang", default="", type=str, help='Target language(s), comma-separated (auto-detected when omitted)')
            parser.add_argument("--strict-parse-mode", action="store_true", help="Enable the strict way to parse code")
            parser.add_argument("-inc", "--incremental", action="store_true", help="Reuse previous analysis results for GIR, scope and cfg")
            parser.add_argument("--default-settings", type=str, help="Specify the default settings folder")
            parser.add_argument("--additional-settings", "--rules", dest="additional_settings", type=str, help="Extra rules folder layered on top of default_settings")
            parser.add_argument("--graph", action="store_true", help="Output sfg (state flow graph) to .dot files")
            parser.add_argument("--complete-graph", action="store_true", help="Output the sfg with more detailed information for each node")
            parser.add_argument("--enable-p2", action="store_true", help="Enable the second phase of analysis")
            parser.add_argument("--basic-semantics", action="store_true", help="Only run P1 basic structural semantic analysis")
            parser.add_argument("--enable-context-budget", action="store_true", help="Enable P3 context budget (per-method/per-entry context limits, default off)")
            parser.add_argument("--scope-files", default=[], action="append", help="Limit analysis to target seed file(s) and their local import neighborhood (repeatable or comma-separated)")
            parser.add_argument("--scope-hops", default=1, type=int, help="Import-expansion hop depth from --scope-files (default: 1)")
            parser.add_argument("--max-scope-files", default=80, type=int, help="Maximum files included in a scoped slice (default: 80)")
            parser.add_argument("--include-sibling-files", default=0, type=int, help="Include up to N same-directory sibling files for parity checks (not added as entry seeds)")
            parser.add_argument("--entry-methods", default=[], action="append", help="Extra entry method(s) as method_name or rel/path.py:method_name (repeatable or comma-separated)")
            parser.add_argument("--auto-entry-on-scope", action="store_true", help="Automatically register methods in seed --scope-files as P3 entry points")
            parser.add_argument("--max-auto-entries", default=60, type=int, help="Maximum auto-discovered entry points when --auto-entry-on-scope is set (0 = unlimited, default: 60)")
            parser.add_argument("--max-entry-seconds", default=0, type=int, help="Override per-entry wall-clock limit in seconds (0 = use config default)")
            parser.add_argument("--max-global-seconds", default=0, type=int, help="Override global P3 wall-clock limit in seconds (0 = unlimited / env default)")
            parser.add_argument("--max-total-context", default=0, type=int, help="Override P3 MAX_TOTAL_CONTEXT budget (0 = use config default)")
            parser.add_argument("--taint-entry-params", action="store_true", help="Treat formal parameters of each active entry-point method (excluding self/cls/this) as taint sources")

            parser.add_argument("--nomock", action="store_true", help="Disable the external processing module")
            parser.add_argument("--sarif", action="store_true", help="Also export taint flows in SARIF 2.1.0 format")
            parser.add_argument("--format", dest="output_format", choices=["text", "json", "sarif"], default="text", help="Terminal output format for taint findings (default: text)")
            parser.add_argument("--fail-on-finding", action="store_true", help="Exit with code 2 when taint analysis reports any findings")

        return self

    @staticmethod
    def _split_list_option(value):
        if not value:
            return []
        raw_items = [value] if isinstance(value, str) else list(value)
        result = []
        for item in raw_items:
            for part in str(item).split(","):
                cleaned = part.strip()
                if cleaned and cleaned not in result:
                    result.append(cleaned)
        return result

    def merge_options(self, parsed_args):
        for key, value in vars(parsed_args).items():
            if key in ("scope_files", "entry_methods"):
                items = self._split_list_option(value)
                if items:
                    setattr(self.options, key, items)
                continue
            if util.is_available(value):
                setattr(self.options, key, value)

    def obtain_default_options(self):
        return types.SimpleNamespace(
            quiet = False,
            event_handlers = [],
            lang = "",
            benchmark = False,
            android = False,
            cores = 1,
            print_stmts = False,
            included_headers = "",
            enable_header_preprocess = False,
            debug = False,
            force = False,
            recursive = True,
            workspace = config.DEFAULT_WORKSPACE,
            default_workspace_dir = config.DEFAULT_WORKSPACE,
            sub_command = "",
            in_path = "",
            incremental = False,
            default_settings = config.DEFAULT_SETTINGS_PATH,
            additional_settings = "",
            graph = False,
            complete_graph = False,
            nomock = False,
            enable_p2 = False,
            basic_semantics = False,
            enable_context_budget = False,
            scope_files = [],
            scope_hops = 1,
            max_scope_files = 80,
            include_sibling_files = 0,
            entry_methods = [],
            auto_entry_on_scope = False,
            max_auto_entries = 60,
            max_entry_seconds = 0,
            max_global_seconds = 0,
            max_total_context = 0,
            taint_entry_params = False,
            strict_parse_mode = False,
            sarif = False,
            output_format = "text",
            fail_on_finding = False,
        )

    def print_help(self):
        self.main_parser.print_help()

    def validate(self):
        correctness = True
        if not self.options.sub_command:
            correctness = False
        else:
            if self.options.sub_command != "taint" and not self.options.lang:
                correctness = False
            elif self.options.sub_command != "taint" and not self.options.in_path:
                correctness = False

        if len(self.options.default_settings) == 0:
            correctness = False
        elif not os.path.isdir(self.options.default_settings):
            util.error_and_quit(f"Default settings directory not found: {self.options.default_settings}")

        extra_settings = getattr(self.options, "additional_settings", "")
        if extra_settings and not os.path.isdir(extra_settings):
            util.error_and_quit(f"Additional settings / rules directory not found: {extra_settings}")

        if not correctness:
            self.print_help()
            sys.exit(1)

    def adjust_lang(self):
        if self.options.lang:
            lang_list = [item.strip() for item in self.options.lang.split(",") if item.strip()]
            if not lang_list:
                util.error_and_quit("The target lang should be specified.")
            self.options.lang = lang_list
            return

        if self.options.sub_command != "taint" and self.options.in_path:
            detected = lang_config.detect_languages(self.options.in_path)
            if not detected:
                util.error_and_quit(
                    f"No supported source files found in {self.options.in_path}. "
                    "Specify target language explicitly with -l <lang>."
                )
            self.options.lang = detected
            self.options._auto_detected_lang = True
            return

        self.options.lang = []

    def parse_cmds(self):
        args = self.main_parser.parse_args()
        self.merge_options(args)
        self.adjust_lang()
        self.validate()
        return self.options
