import subprocess
import os
import tempfile

class GhidraTool:
    """Ghidra 命令行工具封装"""
    
    def __init__(self, binary_path, ghidra_install_dir="/opt/ghidra"):
        self.binary_path = binary_path
        self.ghidra_dir = ghidra_install_dir
        self.analyze_script = self._create_analyze_script()
    
    def _create_analyze_script(self):
        """创建一个简单的Ghidra分析脚本"""
        script_content = """
// @ts-check
// Ghidra analysis script
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;

public class StaticAnalysisScript extends GhidraScript {
    public void run() throws Exception {
        PrintWriter out = new PrintWriter(new FileWriter(getScriptArgs()[0]));
        
        // 输出函数列表
        out.println("=== Ghidra Function List ===");
        FunctionManager fm = currentProgram.getFunctionManager();
        for (Function func : fm.getFunctions(true)) {
            out.printf("Function: %s at %s\n", func.getName(), func.getEntryPoint());
        }
        
        // 输出导入符号
        out.println("\n=== Imported Symbols ===");
        SymbolTable st = currentProgram.getSymbolTable();
        for (Symbol sym : st.getAllSymbols(true)) {
            if (sym.isExternal()) {
                out.printf("External: %s at %s\n", sym.getName(), sym.getAddress());
            }
        }
        
        // 输出字符串引用
        out.println("\n=== String References ===");
        Listing listing = currentProgram.getListing();
        for (Data data : listing.getDefinedData(true)) {
            if (data.getDataType().getName().contains("string")) {
                out.printf("String at %s: %s\n", data.getAddress(), data.getValue());
            }
        }
        
        out.close();
    }
}
"""
        # 写入临时文件
        fd, path = tempfile.mkstemp(suffix=".java")
        with os.fdopen(fd, 'w') as f:
            f.write(script_content)
        return path
    
    def analyze(self):
        """运行Ghidra无头分析"""
        output_file = tempfile.mktemp(suffix=".txt")
        
        # Ghidra headless命令
        cmd = [
            f"{self.ghidra_dir}/support/analyzeHeadless",
            "/tmp/ghidra_projects",  # 项目目录
            "challenge_project",     # 项目名
            "-import", self.binary_path,
            "-postScript", self.analyze_script, output_file,
            "-deleteProject"         # 分析完后删除项目
        ]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if os.path.exists(output_file):
                with open(output_file, 'r') as f:
                    content = f.read()
                os.remove(output_file)
                return f"=== Ghidra Analysis Result ===\n{content}"
            else:
                return f"=== Ghidra Analysis ===\nStdout: {result.stdout}\nStderr: {result.stderr}"
        except Exception as e:
            return f"=== Ghidra Analysis Failed ===\n{str(e)}\nNote: Ghidra headless mode may not be available. Using r2 as primary tool."
    
    def cleanup(self):
        """清理临时脚本"""
        if os.path.exists(self.analyze_script):
            os.remove(self.analyze_script)
