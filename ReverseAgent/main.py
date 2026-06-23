import os
import sys
from rich.console import Console
from rich.panel import Panel

console = Console()

def check_environment():
    console.print(Panel.fit("🚀 Reverse Engineering Agent Starting...", style="bold blue"))

    # 1. 检查 Ghidra 路径
    ghidra_path = "/home/ky/tools/ghidra/support/analyzeHeadless"
    if os.path.exists(ghidra_path):
        console.print(f"[green]✔[/green] Ghidra found at: {ghidra_path}")
    else:
        console.print(f"[red]✘[/red] Error: Ghidra not found at {ghidra_path}")
        return False

    # 2. 检查 Java (Ghidra 必须依赖)
    java_check = os.system("java -version > /dev/null 2>&1")
    if java_check == 0:
        console.print("[green]✔[/green] Java environment detected.")
    else:
        console.print("[red]✘[/red] Error: Java is missing or not in PATH.")
        return False

    console.print("\n[bold]Environment Ready! Waiting for commands...[/bold]")
    return True

if __name__ == "__main__":
    if check_environment():
        # 这里未来将加入交互式循环
        pass
