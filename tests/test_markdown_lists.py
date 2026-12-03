"""``normalize_markdown_lists`` and ``render_markdown``: lists written directly under a line of text and
nested with two-space indents render as lists."""

import pytest

from app.security import normalize_markdown_lists, render_markdown


def html(text):
    return str(render_markdown(text))


def test_a_list_directly_under_a_line_of_text_renders_as_a_list():
    out = html("**Examples:**\n- one\n- two\n")
    assert out.count("<ul>") == 1 and out.count("<li>") == 2
    assert "<li>one</li>" in out and "<li>two</li>" in out


def test_an_ordered_list_directly_under_text_renders_as_a_list():
    out = html("Steps:\n1. first\n2. second\n")
    assert "<ol>" in out and out.count("<li>") == 2


@pytest.mark.parametrize("marker", ["-", "*", "+"])
def test_every_bullet_marker_starts_a_list(marker):
    out = html(f"Intro\n{marker} a\n{marker} b\n")
    assert out.count("<li>") == 2


def test_two_space_nesting_renders_as_nested_lists():
    out = html("Items:\n- parent\n  - child\n  - child two\n- next\n")
    assert out.count("<ul>") == 2 and out.count("<li>") == 4
    assert "<li>parent<ul>" in out


def test_three_levels_of_two_space_nesting():
    out = html("- a\n  - b\n    - c\n")
    assert out.count("<ul>") == 3


def test_ordered_list_with_three_space_nesting():
    out = html("1. a\n   - b\n2. c\n")
    assert out.count("<ol>") == 1 and out.count("<ul>") == 1


def test_four_space_nesting_is_unchanged():
    text = "Items:\n\n- parent\n    - child\n"
    assert normalize_markdown_lists(text) == text
    assert html(text).count("<ul>") == 2


def test_a_lazy_continuation_line_stays_in_its_item():
    out = html("Intro\n- one\ncontinues here\n- two\n")
    assert out.count("<li>") == 2 and "continues here" in out


def test_a_list_after_a_blank_line_is_unchanged():
    text = "Intro\n\n- one\n- two\n"
    assert normalize_markdown_lists(text) == text


def test_fenced_code_is_untouched():
    text = "Run:\n```\ntext\n- not a list\n  - nor this\n```\n~~~\nline\n* star\n~~~\n"
    assert normalize_markdown_lists(text) == text
    out = html(text)
    assert "<li>" not in out and "- not a list" in out


def test_a_list_after_a_closed_fence_is_normalised():
    text = "```\ncode\n```\nafter\n- item\n"
    assert normalize_markdown_lists(text) == "```\ncode\n```\nafter\n\n- item\n"


def test_a_table_is_untouched():
    text = "| a | b |\n|---|---|\n| 1 | 2 |\n"
    assert normalize_markdown_lists(text) == text
    assert "<table>" in html(text)


def test_headings_are_untouched():
    text = "# Title\n\n## Section\n\nbody\n"
    assert normalize_markdown_lists(text) == text
    assert "<h1" in html(text) and "<h2" in html(text)


@pytest.mark.parametrize("rule", ["---", "***", "___", "* * *", "- - -", "_ _ _"])
def test_a_thematic_break_is_not_a_list_item(rule):
    text = f"above\n{rule}\nbelow\n"
    assert normalize_markdown_lists(text) == text


def test_a_line_starting_with_bold_is_not_a_list_item():
    text = "above\n**bold** start\n**more**\n"
    assert normalize_markdown_lists(text) == text


def test_a_list_item_that_is_bold_is_a_list_item():
    out = html("Intro\n* **bold** item\n")
    assert "<li><strong>bold</strong> item</li>" in out


def test_a_setext_underline_is_untouched():
    text = "Title\n---\n\nbody\n"
    assert normalize_markdown_lists(text) == text
    assert "<h2" in html(text)


def test_a_blockquote_followed_by_a_list_is_untouched():
    text = "> quoted\n- item\n"
    assert normalize_markdown_lists(text) == text


@pytest.mark.parametrize("text", [
    "Intro\n- a\n  - b\n    - c\n- d\n\nTail\n1. x\n   - y\n",
    "A:\n- one\n * two\n",
    "x\n - a\n   - b\n",
    "```\n- a\n```\n- b\n  - c\n",
    "Items:\n - a\n  - b\n",
    "1) a\n2) b\n",
    "a\n1. a\n   1. b\n",
    "- a\n\n  para\n  - b\n",
])
def test_normalising_twice_gives_the_same_text(text):
    once = normalize_markdown_lists(text)
    assert normalize_markdown_lists(once) == once


@pytest.mark.parametrize("text", [
    "", "plain\n", "line one\nline two\n\nline three\n", "a - b\nc * d\n", "# H\n\ntext 1. not a list\n",
    "price: 3.5 dollars\n", "- \n", "word\n-\nword",
])
def test_text_without_lists_is_byte_identical(text):
    assert normalize_markdown_lists(text) == text


def test_two_runs_separated_by_text_are_normalised_independently():
    text = "- a\n  - b\n\nText\n- c\n    - d\n"
    out = normalize_markdown_lists(text)
    assert out == "- a\n    - b\n\nText\n\n- c\n    - d\n"


def test_render_markdown_of_nothing_is_empty():
    assert html(None) == "" and html("") == ""


def test_raw_html_is_still_stripped_in_lists():
    out = html("Intro\n- <script>alert(1)</script> ok\n")
    assert "<script" not in out and "<li>" in out
