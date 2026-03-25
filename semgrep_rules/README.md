In order to gain a better understanding of semgrep I created two separate rule files.

# Python System Calls

The `system_calls_semgrep.yaml` file a very simple rule set that matches python code where an `os.system()` call is made or `subprocess.call()` is made.

# API Key Search

The `api_key_search_semgrep.yaml` file is a single rule that searches for hardcoded API keys within code repositories. 