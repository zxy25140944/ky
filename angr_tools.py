# angr_tools.py
import angr
import string

# 全局变量，保存当前的 angr 项目状态
project = None
simgr = None
full_solution = None  # 保存完整的密码字符串

def init_angr(binary_path):
    """初始化 angr 项目"""
    global project, simgr, full_solution
    project = angr.Project(binary_path, auto_load_libs=False)
    simgr = project.factory.simulation_manager()
    full_solution = None
    return "angr 初始化成功，已加载目标程序。"

def explore_path(find_str="Success", avoid_str="trapped"):
    """工具1：受控探索。"""
    global simgr, full_solution
    if not simgr:
        return "错误：请先初始化 angr！"
    
    simgr.explore(find=lambda s: find_str.encode() in s.posix.dumps(1), 
                  avoid=lambda s: avoid_str.encode() in s.posix.dumps(1))
    
    if simgr.found:
        # 找到路径后，一次性求出完整密码
        found_state = simgr.found[0]
        raw_solution = found_state.posix.dumps(0)
        # 过滤掉不可打印字符和结束符
        full_solution = ''.join(chr(b) for b in raw_solution if chr(b) in string.printable and b != 0 and chr(b) != '@')
        return f"探索成功！找到了 {len(simgr.found)} 条到达 '{find_str}' 的路径。"
    else:
        return f"探索失败，未能找到包含 '{find_str}' 的路径。"

def solve_single_byte(byte_index):
    """工具2：单字节求解。从已求出的完整密码中截取指定位置的字符。"""
    global full_solution
    if not full_solution:
        return "错误：还没有找到成功路径，无法求解！"
    
    if byte_index < len(full_solution):
        char = full_solution[byte_index]
        return f"第 {byte_index + 1} 位字符求解成功，ASCII 对应字符为: '{char}'"
    else:
        return f"错误：密码总长度只有 {len(full_solution)} 位，索引 {byte_index} 越界！"
