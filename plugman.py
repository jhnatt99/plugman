#!/usr/bin/env python
# -*- coding: utf-8 -*-
""" Plugin Manager """

import argparse
import fnmatch
import json
import sys
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pefile

DEFAULT_TYPES = ["vst2", "vst3"]
#DEFAULT_ROOT = "/c/"
DEFAULT_ROOT = "/c/Program Files/Vstplugins"
DEFAULT_OUTPUT = "./plugins.json"

EXTENSIONS = {
    "vst2": ["vst", "dll"],
    "vst3": ["vst3", "dll"]
}
# TODO: add to config.json
SKIP_DIRS=[
    f"{'C:\\Users\\natte\\OneDrive\\*'}",
    f"{'C:\\Users\\natte\\Dropbox\\*'}",
    f"{'C:\\Users\\natte\\Downloads\\*'}",
]

class Command(Enum):
    SCAN = 'scan'
    VIEW = 'view'

class Result(Enum):
    OK = 0
    CANCELLED = 1
    ABORTED = 2
    ERROR = 3

class Debug:
    class Level(Enum):
        OFF = 0
        BASIC = 1
        VERBOSE = 2

    level = Level.OFF

    @classmethod
    def set_level(self, level: int):
        try:
            self.level = {
                0: self.Level.OFF,
                1: self.Level.BASIC,
                2: self.Level.VERBOSE, 
            }[level]
        except KeyError:
            print("Invalid debug level: Setting to 0 (OFF).")
            self.level = self.Level.OFF
            
    @classmethod
    def print(self, text: str, level:Level = Level.BASIC):
        if level.value <= self.level.value:
            print("[DEBUG] " + text)


def print_message(text: str, quiet: bool = False):
    if not quiet:
        print(f"{text}")


def init_parser():
    parser = argparse.ArgumentParser(description="PlugMan - Plugin Manager")
    parser.add_argument(
        "command",
        type=Command,
        help=f"The command to run.",
    )
    parser.add_argument(
        "-c", "--config",
        type=Path,
        default="config.json",
        help="config file to use"
    )
    parser.add_argument(
        "-d", "--debug",
        type=int, default=0,
        help="run in debug mode"
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="run in quiet mode"
    )
    parser.add_argument(
        "-i", "--include",
        type=str, nargs='+', default=DEFAULT_TYPES,
        help="include plugin types (TODO list defaults)"
    )
    parser.add_argument(
        "-e", "--exclude",
        type=str, nargs='+', default=[],
        help="exclude plugin types"
    )
    parser.add_argument(
        "-f", "--file",
        type=str, default=DEFAULT_OUTPUT,
        help="file to write to or read from"
    )
    parser.add_argument(
        "-r", "--root-dir",
        type=Path,
        help="root directory from where to start searching"
    )
    # parser.add_argument(
    #     "-s", "--scan",
    #     action="store_true",
    #     help="scan for plugins and list results"
    # )
    # parser.add_argument(
    #     "-v", "--view",
    #     action="store_true",
    #     help="view results from file"
    # )

    return parser


# NOTE: I didn't write this, I found it by googling. But it looks
# like it does what it should based on what I've read. 
# UPDATE: not quite, It filters out vst3 files that happen to use
# .dll extenstion. Modified to specify type
def is_vst_plugin(dll_path: str, type: str) -> bool:
    try:
        pe = pefile.PE(dll_path, fast_load=True)
        # Parse only the export directory for speed
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
        )

        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            return False

        exports = {
            exp.name.decode("utf-8", errors="ignore")
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols
            if exp.name
        }

        if type == "vst3":
            return "GetPluginFactory" in exports

        if type == "vst2" and "GetPluginFactory" in exports:
            return False
        return "VSTPluginMain" in exports or "main" in exports

    except pefile.PEFormatError:
        return False


def scan_for_plugins(root: Path, types: List[Dict[str, str]], quiet: bool) -> Tuple[List[Dict[Any, Any]], Result]:
    found_plugins = []

    dirs = []
    for _, dirnames, _ in root.walk():
        dirs += dirnames
    print_message(f"There are {len(dirs)} directories to be scanned. (Note: some may be skipped.)", quiet)
    if not quiet and input("Would you like to continue? ").upper()[0] != 'Y':
        return found_plugins, Result.CANCELLED
    print_message("Scanning for plugins...", quiet)
    cnt = 0
    dirs = []
    skipdirs = []
    result = Result.OK
    try:
        for dirpath, dirnames, filenames in root.walk():
            dirs += dirnames
            cnt += len(dirnames)
            if cnt > 10000:
                print_message(f"...{len(dirs)} directories...", quiet)
                cnt = 0
            skip = False
            for sd in SKIP_DIRS:
                if fnmatch.fnmatch(dirpath, sd):
                    Debug.print(f"SKIPPING  {dirpath}", Debug.Level.VERBOSE)
                    skip = True
                    break
            if skip:
                continue
            Debug.print(f"Searching {dirpath}...", Debug.Level.VERBOSE)
            for f in filenames:
                Debug.print(f"filename: {f}", Debug.Level.VERBOSE)
                for type, extensions in EXTENSIONS.items():
                    if type in types:
                        ext = Path(f).suffix.lstrip('.')
                        if ext in extensions:
                            fullpath = dirpath / f
                            if ext == 'dll':
                                if not is_vst_plugin(fullpath, type):
                                    continue
    #                        print_message(f"  {type} plugin found: {f}", quiet)
                            found_plugins.append(
                            {
                                "name": f,
                                "type": type,
                                "fullpath": str(fullpath),
                            }
                        )
    except KeyboardInterrupt:
        print(f"Scan iterrupted by user.")
        result = Result.ABORTED
    print_message(f"{len(dirs)} directories have been scanned.", quiet)
    return found_plugins, result


def display_plugins(plugins: List[Dict[str, Any]]):
    print(f"{'NAME':<30}  {'TYPE':<5}  {'LOCATION':<50}")
    print(f"{'=' * 30}  {'=' * 5}  {'=' * 50}")
    for p in plugins:
        print(f"{p['name']:<30}  {p['type']:<5}  {str(Path(p['fullpath']).parent):<50}")


if __name__ == "__main__":
    parser = init_parser()

    args = parser.parse_args()

    Debug.set_level(args.debug)

    try:
        config = json.load(open(args.config, 'r'))
    except FileNotFoundError:
        sys.exit(f"Config file not found: {args.config}")

    options = {}
    options['types'] = set(config.get('types', args.include)) - set(args.exclude)
    options['root'] = args.root_dir or Path(config.get('root', DEFAULT_ROOT))

    Debug.print(f"options = {options}")

    command = args.command.value.lower()
    if command == Command.SCAN.value:
        plugins, result = scan_for_plugins(options['root'], options['types'], args.quiet)
        print()
#        Debug.print(f"FOUND PLUGINS: {json.dumps(plugins, indent=4)}")
        write = True
        if result == Result.CANCELLED:
            print_message(f"Scan cancelled. File not updated.")
            write = False
        elif result == Result.ABORTED:
            print_message(f"Scan aborted after {len(plugins)} found. Results are incomplete.")
            write = input("Would you like to update the file anyway? ").upper()[0] == 'Y'
        else:
            print_message(f"Scan complete. {len(plugins)} plugins found.")
        if write:
            with open(args.file, "w") as jfile:
                json.dump(plugins, jfile, indent=4)
            print_message(f"Results saved in {args.file}.", args.quiet)
        if not args.quiet and len(plugins) > 0:
            if input("Would you like to display the results? ").upper()[0] == 'Y':
                print()
                display_plugins(plugins)

    elif command == Command.VIEW.value:
        with open(args.file, "r") as jfile:
            plugins = json.load(jfile)
        display_plugins(plugins)

    else:
        print(f"Invalid command: {command}")
        sys.exit(1)
