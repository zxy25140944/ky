# agent.py
import os
import json
import time
from datetime import datetime
from dotenv import load_dotenv
from openai import OpenAI
from tools.r2_tool import R2Tool

# 加载环境变量
load_dotenv()

# 配置 DeepSeek API (兼容 OpenAI 接口)
client = OpenAI(
    api_key=os.getenv("DEEPSEEK_API_KEY"),
    base_url="https://api.deepseek.com"
)

TARGET_FILE = "output/challenge"
LOG_FILE = "logs/run.txt"
OUTPUT_JSON = "vuln.json"

# 初始化工具
r2 = R2Tool(TARGET_FILE)

# 定义工具描述，供 LLM 调用
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "r2_get_info",
            "description": "Get basic binary info (arch, bits, protections). No arguments needed.",
            "parameters": {"type": "object", "properties": {}}
        }
    },
    {
        "type": "function",
        "function": {
            "name": "r2_get_imports",
            "description": "List imported functions (e.g., fgets, strcpy). No arguments needed.",
            "parameters": {"type": "object", "properties": {}}
        }
    },
    {
        "type": "function",
        "function": {
            "name": "r2_list_functions",
            "description": "List all analyzed functions and their addresses. No arguments needed.",
            "parameters": {"type": "object", "properties": {}}
        }
    },
    {
        "type": "function",
        "function": {
            "name": "r2_disasm_address",
            "description": "Disassemble code at a specific memory address.",
            "parameters": {
                "type": "object",
                "properties": {
                    "address": {"type": "string", "description": "Hex address, e.g., '0x401264'"},
                    "length": {"type": "integer", "description": "Number of bytes to disassemble (default 64)"}
                },
                "required": ["address"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "r2_find_xrefs",
            "description": "Find cross-references (callers) to a specific function name (e.g., 'fgets').",
            "parameters": {
                "type": "object",
                "properties": {
                    "func_name": {"type": "string", "description": "Function name, e.g., 'fgets'"}
                },
                "required": ["func_name"]
            }
        }
    }
]

def run_agent():
    log_content = []
    def log(msg):
        print(msg)
        log_content.append(msg)

    log(f"=== ReAct Agent Static Analysis Log ===")
    log(f"Target: {TARGET_FILE}")
    log(f"Start Time: {datetime.now().isoformat()}\n")

    # System Prompt: 这里的提示词非常关键，指导 Agent 如何思考
    system_prompt = """
    You are an expert Binary Security Analyst. Your goal is to find vulnerabilities in a stripped ELF binary using Radare2.
    
    Workflow:
    1. Check binary protections (Canary, NX, PIE).
    2. List imports to find dangerous functions (fgets, gets, strcpy, scanf, system).
    3. List functions to find the entry point or main logic. Note: The binary is stripped, so 'main' might not be named 'main'. Look for the function that calls __libc_start_main or is called by entry0.
    4. Disassemble suspicious functions to trace data flow.
    5. Identify if user input (via fgets/scanf) flows into a buffer without proper bounds checking, or into a format string.
    
    Output Format:
    When you have found the vulnerability, you MUST output a JSON object strictly following this format:
    {
      "vuln_type": "Type of vulnerability (e.g., Stack Buffer Overflow)",
      "location": "Function name or Address where the sink is",
      "cause": "Brief explanation of how untrusted input reaches the dangerous operation"
    }
    Do not output anything else after the JSON.
    """

    messages = [{"role": "system", "content": system_prompt}]
    
    # 初始观察：把二进制基本信息塞进去，省得 Agent 第一步还要调工具
    initial_obs = f"Target file: {TARGET_FILE}\n"
    initial_obs += f"Info:\n{r2.get_info()}\n"
    initial_obs += f"Imports:\n{r2.get_imports()}\n"
    messages.append({"role": "user", "content": f"Here is the initial info of the binary:\n{initial_obs}\nPlease start your analysis."})

    step = 0
    max_steps = 20
    
    while step < max_steps:
        step += 1
        log(f"--- Step {step} ---")
        
        # 1. Thought & Action (Call LLM)
        try:
            response = client.chat.completions.create(
                model="deepseek-chat", # 或者 deepseek-coder
                messages=messages,
                tools=TOOLS,
                tool_choice="auto"
            )
        except Exception as e:
            log(f"API Error: {e}")
            break

        choice = response.choices[0]
        message = choice.message
        messages.append(message) # Add assistant reply to history
        
        log(f"Thought: {message.content}")

        # Check if finished (JSON output)
        if "{" in message.content and "vuln_type" in message.content:
            log("Agent finished analysis.")
            save_results(message.content)
            save_log(log_content)
            return

        # 2. Tool Execution
        if message.tool_calls:
            for tool_call in message.tool_calls:
                func_name = tool_call.function.name
                args = json.loads(tool_call.function.arguments)
                
                log(f"Action: {func_name}({args})")
                
                observation = ""
                try:
                    if func_name == "r2_get_info":
                        observation = r2.get_info()
                    elif func_name == "r2_get_imports":
                        observation = r2.get_imports()
                    elif func_name == "r2_list_functions":
                        observation = r2.list_functions()
                    elif func_name == "r2_disasm_address":
                        observation = r2.disasm_at_address(args.get('address'), args.get('length', 64))
                    elif func_name == "r2_find_xrefs":
                        observation = r2.find_xrefs(args.get('func_name'))
                except Exception as e:
                    observation = f"Tool execution error: {str(e)}"
                
                log(f"Observation: {observation[:500]}...") # Log truncated
                
                # Add tool result to history
                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "content": observation
                })
        else:
            log("No tool call made. Agent might be confused or finished.")
            # Force finish if no tool call and no JSON
            if step > 5: 
                log("Stopping due to inactivity.")
                break

    save_log(log_content)

def save_results(json_str):
    try:
        # Extract JSON from text if there's extra text
        start = json_str.find('{')
        end = json_str.rfind('}') + 1
        clean_json = json_str[start:end]
        data = json.loads(clean_json)
        
        with open(OUTPUT_JSON, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"\n[SUCCESS] Saved results to {OUTPUT_JSON}")
    except Exception as e:
        print(f"\n[ERROR] Failed to parse JSON: {e}")
        print(f"Raw content: {json_str}")

def save_log(content):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, 'w') as f:
        f.write('\n'.join(content))
    print(f"[INFO] Log saved to {LOG_FILE}")

if __name__ == "__main__":
    run_agent()
