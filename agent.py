import openai
import json
import os
import ast
import angr
from tools import AngrTools

# 禁用 unicorn 引擎以避免警告
angr.options.UNICORN = False

# ===== DeepSeek 客户端配置 =====
client = openai.OpenAI(
    api_key=os.getenv("DEEPSEEK_API_KEY", "sk-dca789fff27a***************6c2ee"),
    base_url="https://api.deepseek.com"
)

def get_key_addresses(binary_path):
    proj = angr.Project(binary_path, auto_load_libs=False)
    trap_symbol = proj.loader.find_symbol('gadget_trap')
    if trap_symbol is None:
        raise ValueError("未找到 gadget_trap 符号")
    trap_addr = trap_symbol.rebased_addr

    success_str_addr = None
    for section in proj.loader.main_object.sections:
        if section.name == '.rodata':
            data = proj.loader.memory.load(section.vaddr, section.memsize)
            offset = data.find(b'Success!')
            if offset != -1:
                success_str_addr = section.vaddr + offset
                break
    if success_str_addr is None:
        raise ValueError("未在二进制中找到 'Success!' 字符串")

    cfg = proj.analyses.CFGFast(data_references=True, cross_references=True)
    check_func = cfg.kb.functions.get('check_password')
    if check_func is None:
        raise ValueError("未找到 check_password 函数")

    xrefs = cfg.kb.xrefs.get_xrefs_by_dst(success_str_addr)
    success_block_addr = None
    for xref in xrefs:
        ins_addr = xref.ins_addr
        if check_func.addr <= ins_addr < check_func.addr + check_func.size:
            block = cfg.model.get_any_node(ins_addr)
            if block is not None:
                success_block_addr = block.addr
                break
    if success_block_addr is None:
        raise ValueError("未找到引用 'Success!' 的基本块")

    return trap_addr, success_block_addr

TRAP_ADDR, SUCCESS_ADDR = get_key_addresses('./crackme')
print(f"陷阱地址: 0x{TRAP_ADDR:x}, 成功块地址: 0x{SUCCESS_ADDR:x}")

tools = [
    {
        "type": "function",
        "function": {
            "name": "explore_to_target",
            "description": "驱动符号执行探索到目标地址，避开指定的陷阱地址。返回探索状态。",
            "parameters": {
                "type": "object",
                "properties": {
                    "find_addr": {"type": "integer", "description": "目标基本块地址（十六进制整数）"},
                    "avoid_addrs": {"type": "array", "items": {"type": "integer"}, "description": "需要避开的地址列表（十六进制整数数组）"}
                },
                "required": ["find_addr", "avoid_addrs"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "solve_stdin",
            "description": "从当前已到达的成功状态中求解标准输入的具体字节序列。调用前必须已用 explore_to_target 到达目标。",
            "parameters": {"type": "object", "properties": {}, "required": []}
        }
    }
]

SYSTEM_PROMPT = f"""你是一个逆向分析助手，可以使用 angr 符号执行工具分析二进制程序。

当前目标程序是一个密码检查程序，关键信息如下：
- 成功路径：当输入正确密码时，程序会执行到地址 0x{SUCCESS_ADDR:x} 的基本块，输出 "Success! Flag is found." 并返回。
- 陷阱路径：程序中的 `gadget_trap` 函数（地址 0x{TRAP_ADDR:x}）是一个死循环，一旦进入会导致符号执行卡死，必须绝对避免。
- 密码读取方式：程序通过 scanf 从标准输入读取最多9个字符的密码。

你必须严格按照以下三步执行，每步都要输出 Thought 和 Action：
第1步：调用 explore_to_target，参数 find_addr={SUCCESS_ADDR:#x}, avoid_addrs=[{TRAP_ADDR:#x}]。
第2步：成功到达目标后，调用 solve_stdin 求解密码。
第3步：求解出密码后，再次调用 explore_to_target 验证目标状态是否仍然可达（使用相同的 find/avoid 参数），并确认求解出的密码正确。最后输出最终密码。
"""

def run_agent():
    angr_tool = AngrTools('./crackme')
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": "请开始逆向分析，找出正确密码。"}
    ]
    final_password = None

    for turn in range(10):
        print(f"\n=== 第 {turn+1} 轮 ===")
        response = client.chat.completions.create(
            model="deepseek-chat",
            messages=messages,
            tools=tools,
            tool_choice="auto"
        )
        msg = response.choices[0].message
        thought = msg.content if msg.content else "(正在决定行动...)"
        print(f"[Thought] {thought}")

        if msg.tool_calls:
            for tool_call in msg.tool_calls:
                func_name = tool_call.function.name
                raw_args = tool_call.function.arguments
                print(f"[Action] 调用工具: {func_name}, 参数: {raw_args}")

                # 容错解析参数：先 JSON，再 Python 字面量
                try:
                    func_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    try:
                        func_args = ast.literal_eval(raw_args)
                    except Exception as e:
                        print(f"[错误] 无法解析参数: {raw_args}, 错误: {e}")
                        continue

                # 执行工具
                if func_name == "explore_to_target":
                    obs, found = angr_tool.explore_to_target(
                        func_args["find_addr"],
                        func_args["avoid_addrs"]
                    )
                elif func_name == "solve_stdin":
                    obs, solution = angr_tool.solve_stdin()
                    if solution:
                        password = solution[:10].decode(errors='ignore')
                        final_password = password
                        obs += f"\n最终密码为: {password}"
                else:
                    obs = f"未知工具: {func_name}"

                print(f"[Observation] {obs}")
                messages.append(msg)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "content": obs
                })
        else:
            print(f"[最终回答] {msg.content}")
            if final_password:
                print(f"\n>>> 成功！密码是: {final_password}")
            else:
                print("任务结束但未获得密码。")
            break
    else:
        print("达到最大轮次，未成功求解。")

if __name__ == "__main__":
    run_agent()
