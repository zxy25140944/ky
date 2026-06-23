# main_agent.py
import os
import json
from dotenv import load_dotenv
from openai import OpenAI
from angr_tools import init_angr, explore_path, solve_single_byte

# 1. 加载环境变量
load_dotenv()
client = OpenAI(api_key=os.getenv("DEEPSEEK_API_KEY"), base_url="https://api.deepseek.com")

# 2. 定义大模型可以调用的工具
tools = [
    {
        "type": "function",
        "function": {
            "name": "explore_path",
            "description": "驱动符号执行引擎探索程序路径。寻找包含 'Success' 的路径，并避开 'trapped' 死循环。",
            "parameters": {
                "type": "object",
                "properties": {
                    "find_str": {"type": "string", "description": "想要到达的成功标志"},
                    "avoid_str": {"type": "string", "description": "需要避开的失败标志"}
                },
                "required": ["find_str", "avoid_str"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "solve_single_byte",
            "description": "单字节求解工具。在找到成功路径后，求解密码中指定索引位置（从0开始）的字符。",
            "parameters": {
                "type": "object",
                "properties": {
                    "byte_index": {"type": "integer", "description": "密码的索引位置，从 0 开始。例如 0 代表第1位，1 代表第2位"}
                },
                "required": ["byte_index"]
            }
        }
    }
]

# 3. 工具执行分发器
def execute_tool(name, args):
    if name == "explore_path":
        return explore_path(**args)
    elif name == "solve_single_byte":
        return solve_single_byte(**args)
    return "未知工具"

# 4. ReAct 主循环
def run_agent():
    log_lines = []
    print("🤖 Agent 启动，正在分析 crackme...")
    
    init_msg = init_angr("./crackme")
    
    # 核心：在提示词中明确要求大模型逐字节推理
    messages = [
        {"role": "system", "content": "你是一个逆向工程专家。你的任务是分析 crackme 程序并找到正确的密码。请一步步思考（Thought），调用工具（Action），并根据观察结果（Observation）继续推理。"},
        {"role": "user", "content": f"目标程序已加载。{init_msg} \n\n【重要任务要求】：\n1. 第1轮：请先调用 explore_path 探索到达 'Success' 的路径，避开 'trapped'。\n2. 第2轮：调用 solve_single_byte 求解密码的第 0 位（索引为0）。\n3. 第3轮：调用 solve_single_byte 求解密码的第 1 位（索引为1）。\n4. 第4轮：调用 solve_single_byte 求解密码的第 2 位（索引为2）。\n5. 第5轮：调用 solve_single_byte 求解密码的第 3 位（索引为3），并总结最终密码。"}
    ]
    
    round_count = 0
    while round_count < 6:  # 允许最多6轮对话
        round_count += 1
        log_lines.append(f"\n--- 🧠 第 {round_count} 轮思考 ---")
        print(f"\n--- 🧠 第 {round_count} 轮思考 ---")
        
        response = client.chat.completions.create(
            model="deepseek-chat",
            messages=messages,
            tools=tools,
            tool_choice="auto"
        )
        
        assistant_message = response.choices[0].message
        messages.append(assistant_message)
        
        if assistant_message.content:
            log_lines.append(f"[Thought]: {assistant_message.content}")
            print(f"[Thought]: {assistant_message.content}")
            
        if assistant_message.tool_calls:
            for tool_call in assistant_message.tool_calls:
                func_name = tool_call.function.name
                func_args = json.loads(tool_call.function.arguments)
                log_lines.append(f"[Action]: 调用工具 {func_name}，参数: {func_args}")
                print(f"[Action]: 调用工具 {func_name}，参数: {func_args}")
                
                observation = execute_tool(func_name, func_args)
                log_lines.append(f"[Observation]: {observation}")
                print(f"[Observation]: {observation}")
                
                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "content": observation
                })
        else:
            log_lines.append("✅ Agent 认为任务已完成。")
            print("✅ Agent 认为任务已完成。")
            break

    # 保存日志
    with open("agent_run_log.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(log_lines))
    print("\n📝 运行日志已自动保存至 agent_run_log.txt")

if __name__ == "__main__":
    run_agent()
