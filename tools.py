import angr
import claripy
import logging

logging.getLogger('angr').setLevel(logging.WARNING)

class AngrTools:
    def __init__(self, binary_path):
        self.proj = angr.Project(binary_path, auto_load_libs=False)
        # 创建符号输入位向量
        self.symbolic_input = claripy.BVS('input', 8 * 10)
        # 不再在此创建固定的 simgr，改为在 explore_to_target 中每次新建

    def explore_to_target(self, find_addr, avoid_addrs):
        """
        每次调用都从全新的初始状态开始探索，避免状态耗尽。
        """
        # 创建全新的初始状态，正确配置符号 stdin
        # 方法1：通过 SimFile 的 content 和 size 参数
        state = self.proj.factory.entry_state(
            stdin=angr.SimFile('/dev/stdin', content=self.symbolic_input, size=10),
            add_options={
                angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS,
                angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
            }
        )
        # 重置 simgr 为全新状态
        self.simgr = self.proj.factory.simulation_manager(state)

        # 执行探索
        self.simgr.explore(find=find_addr, avoid=avoid_addrs, num_find=1)

        found = len(self.simgr.found) > 0
        active = len(self.simgr.active)
        obs = f"探索结果：找到目标状态={found}, 活跃状态数={active}"
        if found:
            obs += f"\n到达目标地址 0x{find_addr:x}，可求解输入。"
        return obs, found

    def solve_stdin(self, state_idx=0):
        if not hasattr(self, 'simgr') or len(self.simgr.found) == 0:
            return "无成功状态。请先执行 explore_to_target 并成功到达目标。", None
        state = self.simgr.found[state_idx]
        try:
            concrete_bytes = state.solver.eval(self.symbolic_input, cast_to=bytes)
            return f"求解成功：{concrete_bytes[:10]}", concrete_bytes
        except Exception as e:
            return f"求解失败：{e}", None
