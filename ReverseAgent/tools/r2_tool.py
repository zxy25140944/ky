# tools/r2_tool.py
import subprocess
import json
import os

class R2Tool:
    def __init__(self, binary_path):
        self.binary_path = binary_path
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Binary not found: {binary_path}")

    def _run_r2(self, cmd):
        """执行 radare2 命令并返回输出"""
        # -q: quiet mode, -c: command
        full_cmd = f"r2 -q -c '{cmd}' {self.binary_path}"
        try:
            result = subprocess.run(full_cmd, shell=True, capture_output=True, text=True, timeout=10)
            return result.stdout.strip()
        except Exception as e:
            return f"Error running r2: {str(e)}"

    def get_info(self):
        """获取二进制基本信息"""
        return self._run_r2("i")

    def get_imports(self):
        """获取导入函数列表"""
        return self._run_r2("ii")

    def get_strings(self):
        """获取字符串"""
        return self._run_r2("iz")

    def list_functions(self):
        """列出所有识别到的函数"""
        # afl: analyze function list
        return self._run_r2("afl")

    def disasm_at_address(self, address, length=64):
        """
        在指定地址反汇编
        address: hex string like '0x401264' or decimal
        """
        # pdf @ addr: print disassembly of function at addr
        # 如果 addr 不是函数头，radare2 可能会报错或显示不全
        # 这里我们强制先 seek 过去，然后反汇编
        cmd = f"s {address}; pD {length}"
        return self._run_r2(cmd)

    def find_xrefs_to(self, target_func):
        """查找谁调用了目标函数 (例如查找谁调用了 fgets)"""
        # axt @ sym.fgets: show xrefs to this symbol
        return self._run_r2(f"axt @ sym.{target_func}")

    def check_security(self):
        """检查保护机制 (Canary, NX, PIE 等)"""
        return self._run_r2("i~canary,nx,pie,relro")
