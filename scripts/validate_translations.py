#!/usr/bin/env python3
"""Validate Qt Linguist catalogs against extracted source messages and formatting rules."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TRANSLATIONS = ROOT / "translations"
EXPECTED_CATALOG_LANGUAGES = {
    "de": "de_DE", "ar": "ar", "fa": "fa", "zh_CN": "zh_CN", "ko": "ko",
    "ja": "ja", "es": "es", "ru": "ru", "hi": "hi", "ms": "ms",
    "hy": "hy", "tr": "tr", "fr": "fr_FR",
}
# Qt Linguist's required plural-form count for each TS language tag above.
EXPECTED_NUMERUS_FORMS = {
    "de": 2, "ar": 6, "fa": 1, "zh_CN": 1, "ko": 1, "ja": 1, "es": 2,
    "ru": 3, "hi": 2, "ms": 1, "hy": 2, "tr": 1, "fr": 2,
}
EXPECTED_LOCALES = tuple(EXPECTED_CATALOG_LANGUAGES)
PLACEHOLDER_RE = re.compile(r"%(?:L?\d+|n)")
MessageKey = Tuple[str, str, str, str, bool]


class MarkupInspector(HTMLParser):
    """Collect tag counts and reject unbalanced or misnested rich-text tags."""

    VOID_TAGS = {
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
        "meta", "param", "source", "track", "wbr",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.tag_counts: Counter[str] = Counter()
        self.stack: List[str] = []
        self.errors: List[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        self.tag_counts[tag] += 1
        if tag not in self.VOID_TAGS:
            self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        self.tag_counts[tag] += 1
        if not self.stack:
            self.errors.append(f"unexpected closing tag </{tag}>")
        elif self.stack[-1] != tag:
            self.errors.append(f"misnested closing tag </{tag}>; expected </{self.stack[-1]}>")
        else:
            self.stack.pop()

    def handle_startendtag(self, tag: str, attrs: list) -> None:
        self.tag_counts[tag] += 1

    def close(self) -> None:
        super().close()
        if self.stack:
            self.errors.append("unclosed tag(s): " + ", ".join(self.stack))


def message_text(element: Optional[ET.Element]) -> str:
    if element is None:
        return ""
    return "".join(element.itertext())


def message_key(context_name: str, message: ET.Element) -> MessageKey:
    return (
        context_name,
        message_text(message.find("source")),
        message_text(message.find("comment")),
        message.get("id", ""),
        message.get("numerus") == "yes",
    )


def key_description(key: MessageKey) -> str:
    context, source, comment, message_id, numerus = key
    suffix = []
    if comment:
        suffix.append(f"comment={comment!r}")
    if message_id:
        suffix.append(f"id={message_id!r}")
    if numerus:
        suffix.append("numerus")
    detail = f" ({', '.join(suffix)})" if suffix else ""
    return f"{context} / {source!r}{detail}"


def read_entries(path: Path) -> Tuple[ET.Element, Dict[MessageKey, ET.Element], List[str]]:
    root = ET.parse(path).getroot()
    result: Dict[MessageKey, ET.Element] = {}
    errors: List[str] = []
    for context in root.findall("context"):
        context_name = message_text(context.find("name"))
        for message in context.findall("message"):
            translation = message.find("translation")
            if translation is not None and translation.get("type") in {"obsolete", "vanished"}:
                continue
            key = message_key(context_name, message)
            if key in result:
                errors.append(f"duplicate active source message: {key_description(key)}")
            result[key] = message
    return root, result, errors


def locate_lupdate(requested: Optional[str]) -> Optional[str]:
    if requested:
        candidate = shutil.which(requested)
        if candidate:
            return candidate
        if Path(requested).is_file():
            return str(Path(requested).resolve())
        return None

    for name in ("lupdate", "lupdate6", "lupdate-qt6"):
        candidate = shutil.which(name)
        if candidate:
            return candidate

    for name in ("qtpaths6", "qtpaths"):
        qtpaths = shutil.which(name)
        if not qtpaths:
            continue
        result = subprocess.run(
            [qtpaths, "--query", "QT_INSTALL_BINS"],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            candidate = Path(result.stdout.strip()) / "lupdate"
            if candidate.is_file():
                return str(candidate)
    return None


def extract_source_inventory(root: Path, lupdate: Optional[str]) -> Dict[MessageKey, ET.Element]:
    executable = locate_lupdate(lupdate)
    if not executable:
        raise RuntimeError(
            "Qt lupdate was not found. Install Qt LinguistTools, add lupdate to PATH, "
            "or pass --lupdate <path>."
        )

    with tempfile.TemporaryDirectory(prefix="9ns-i18n-") as temp_dir:
        inventory_path = Path(temp_dir) / "source-inventory.ts"
        command = [executable, "-recursive", str(root / "src"), "-ts", str(inventory_path)]
        result = subprocess.run(command, cwd=str(root), check=False, capture_output=True, text=True)
        if result.returncode != 0 or not inventory_path.is_file():
            details = (result.stdout + result.stderr).strip()
            raise RuntimeError(f"lupdate could not extract the source inventory: {details}")
        _, inventory, errors = read_entries(inventory_path)
        if errors:
            raise RuntimeError("source inventory contains duplicate messages: " + "; ".join(errors))
        return inventory


def translation_forms(message: ET.Element, translation: ET.Element) -> Tuple[List[str], List[str]]:
    errors: List[str] = []
    numerus_forms = translation.findall("numerusform")
    if message.get("numerus") == "yes":
        forms = []
        for index, form in enumerate(numerus_forms, start=1):
            if form.get("type") == "unfinished":
                errors.append(f"unfinished numerus form {index}")
            forms.append(message_text(form))
        if not forms:
            errors.append("numerus message has no <numerusform> forms")
        return forms, errors
    if numerus_forms:
        errors.append("non-numerus message contains <numerusform> forms")
    return [message_text(translation)], errors


def inspect_markup(text: str) -> Tuple[Counter[str], List[str]]:
    parser = MarkupInspector()
    try:
        parser.feed(text)
        parser.close()
    except Exception as error:  # HTMLParser errors are rare; report instead of accepting malformed markup.
        parser.errors.append(f"markup parser error: {error}")
    return parser.tag_counts, parser.errors


def validate_catalog_message(locale: str, key: MessageKey, message: ET.Element) -> List[str]:
    errors: List[str] = []
    description = key_description(key)
    translation = message.find("translation")
    if translation is None:
        return [f"{locale}: missing translation for {description}"]
    if translation.get("type") == "unfinished":
        return [f"{locale}: unfinished translation for {description}"]

    source_text = key[1]
    source_tags, source_markup_errors = inspect_markup(source_text)
    if source_markup_errors:
        errors.append(f"{locale}: malformed rich text in source for {description}: "
                      + "; ".join(source_markup_errors))

    forms, form_errors = translation_forms(message, translation)
    errors.extend(f"{locale}: {error} for {description}" for error in form_errors)
    if key[4] and forms and len(forms) != EXPECTED_NUMERUS_FORMS[locale]:
        expected_count = EXPECTED_NUMERUS_FORMS[locale]
        errors.append(
            f"{locale}: expected {expected_count} <numerusform> forms, got {len(forms)} for {description}"
        )
    if not forms:
        return errors

    source_placeholders = Counter(PLACEHOLDER_RE.findall(source_text))
    source_line_breaks = source_text.count("\n")
    for index, translated_text in enumerate(forms, start=1):
        form_description = f"{description}, plural form {index}" if key[4] else description
        if not translated_text.strip():
            errors.append(f"{locale}: empty translation for {form_description}")
            continue
        if Counter(PLACEHOLDER_RE.findall(translated_text)) != source_placeholders:
            errors.append(f"{locale}: placeholder mismatch for {form_description}")
        if translated_text.count("\n") != source_line_breaks:
            errors.append(f"{locale}: line-break mismatch for {form_description}")
        translated_tags, markup_errors = inspect_markup(translated_text)
        if markup_errors:
            errors.append(f"{locale}: malformed rich text for {form_description}: "
                          + "; ".join(markup_errors))
        if translated_tags != source_tags:
            errors.append(f"{locale}: rich-text tag mismatch for {form_description}")
    return errors


def validate(
    translations_dir: Path = DEFAULT_TRANSLATIONS,
    source_inventory: Optional[Path] = None,
    lupdate: Optional[str] = None,
) -> List[str]:
    errors: List[str] = []
    if source_inventory is None:
        try:
            inventory = extract_source_inventory(ROOT, lupdate)
        except (OSError, RuntimeError) as error:
            return [str(error)]
    else:
        try:
            _, inventory, inventory_errors = read_entries(source_inventory)
            errors.extend(f"source inventory: {error}" for error in inventory_errors)
        except (ET.ParseError, OSError) as error:
            return [f"source inventory: cannot parse {source_inventory}: {error}"]

    if not inventory:
        return errors + ["source inventory contains no active messages"]

    catalogs: Dict[str, Dict[MessageKey, ET.Element]] = {}
    for locale, expected_language in EXPECTED_CATALOG_LANGUAGES.items():
        path = translations_dir / f"9ns_{locale}.ts"
        if not path.is_file():
            errors.append(f"missing catalog: {path.name}")
            continue
        try:
            root, catalog, catalog_errors = read_entries(path)
        except (ET.ParseError, OSError) as error:
            errors.append(f"{path.name}: cannot parse catalog: {error}")
            continue

        declared_language = root.get("language")
        if declared_language != expected_language:
            errors.append(
                f"{locale}: expected TS language {expected_language!r}, got {declared_language!r}"
            )
        errors.extend(f"{locale}: {error}" for error in catalog_errors)
        catalogs[locale] = catalog

    for locale, catalog in catalogs.items():
        missing = inventory.keys() - catalog.keys()
        extra = catalog.keys() - inventory.keys()
        for key in sorted(missing):
            errors.append(f"{locale}: missing source message {key_description(key)}")
        for key in sorted(extra):
            errors.append(f"{locale}: source message not in inventory {key_description(key)}")
        for key, message in catalog.items():
            errors.extend(validate_catalog_message(locale, key, message))

    if not errors:
        print(f"Validated {len(catalogs)} catalogs against {len(inventory)} extracted source messages.")
    return errors


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--translations-dir", type=Path, default=DEFAULT_TRANSLATIONS,
        help="catalog directory (default: repository translations/)",
    )
    parser.add_argument(
        "--source-inventory", type=Path,
        help="pre-extracted TS source inventory; by default, lupdate scans repository src/",
    )
    parser.add_argument("--lupdate", help="path or command name for Qt lupdate")
    return parser.parse_args()


def main() -> int:
    args = parse_arguments()
    failures = validate(args.translations_dir, args.source_inventory, args.lupdate)
    if failures:
        for failure in failures:
            print(f"ERROR: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
