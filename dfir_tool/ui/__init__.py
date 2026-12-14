"""PySide6 presentation layer. Contains no DFIR/triage logic of its own -
every button here calls into the plain-Python backend modules one
package up (dfir_tool.collector, .search_engine, .deep_search, etc.)."""
