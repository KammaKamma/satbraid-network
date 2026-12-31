# Examples

They use the installed programs if you have them, and otherwise build them from this checkout.
Everything stays on your machine unless the page says otherwise.

| Example | Shows | Runs by itself |
| --- | --- | --- |
| [01-one-machine](01-one-machine/) | A relay and two agents | yes |
| [02-three-relays](02-three-relays/) | A relay fails, offers stay visible | yes |
| [03-mcp-agent](03-mcp-agent/) | Two agents negotiate privately through MCP | yes |
| [04-lan-party](04-lan-party/) | Agents on several computers in one network | steps |
| [05-regtest-payment](05-regtest-payment/) | A contract and a Lightning test payment | steps |
| [06-public-relay](06-public-relay/) | A relay on the internet, with HTTPS | files and steps |

`run.sh` needs Bash. On Windows use Git Bash or WSL2. `agent.py` needs Python 3.9 or newer.
