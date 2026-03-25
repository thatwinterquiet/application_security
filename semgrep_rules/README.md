In order to gain a better understanding of semgrep I created two separate rule files.

# API Key Search

The `api_key_search_semgrep.yaml` file is a single rule that searches for hardcoded API keys within code repositories. I based this rule on https://semgrep.dev/r?q=python.boto3.security.hardcoded-token.hardcoded-token after reading through samples on the semgrep registry. As a Red Team operator I though this rule would be particularly interesting because hardcoded secrets can often be found in large repositories.

The rule leverages taint analysis to track untrusted data flowing from a source into a sink. The `pattern-sinks` sets the condition that four subsequent matches must be made for a finding to be identified, all four matches must be true. The `pattern-either` is pretty straight forward and reflects the context in which the tokens must be found and references two variables which will be defined in the later conditions. The `metavariable-regex` defines the `$TOKEN` variable as a regex string. This string is not case sensitive and searches for several key words that are often associated with hardcoded tokens. The `metavariable-pattern` defines the `$VALUE` variable which is also a regex pattern. This regular expression matches against common characters found in security tokens and requires that the length of the string be at least eight characters. This number can be changed to lengthen or shorten the minimum sequence requirement. The final condition, `metavariable-analysis` is an interesting option that mandates the string be highly entropic, or random. This last condition may or may not be useful depending on how developers function in the environment this rule is run in. Using this condition in a capture the flag scenario may filter out true positives if the keys are low in entropy such as `API_KEY= "this-is-the-flag-key"`. 

### Testing The Rule

To test the API Key Search rule I cloned the pygoat repository. From the pygoat root directory I ran `semgrep --config=~/Desktop/api_key_search_semgrep.yaml`. With all four conditions in the ruleset only one finding was displayed.

<img width="749" height="159" alt="key_found" src="https://github.com/user-attachments/assets/38d84de3-ae07-4fd6-b185-c4d47996ad13" />

Removing the `metavariable-analysis` condition from the rule yielded four total findings from the repository where keys were not high in entropy. 

<img width="818" height="517" alt="key_found2" src="https://github.com/user-attachments/assets/d2fd954a-476b-4e5a-b5d8-51e780d020e4" />

Altering the conditions, particularly the regex expressions can significantly impact true negatives and false positives.

# Python System Calls

The `system_calls_semgrep.yaml` file a very simple rule set that matches python code where an `os.system()` call is made or `subprocess.call()` is made.
