"""Dominance over the block graph of one disassembled function.

``function["cfg"]`` lists blocks by instruction count and edges by block number.
The analyses that need to know which block must run before another build a
:class:`FlowGraph` from it and from the operand records the graph was made of.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

# The dominator computation settles in a few rounds on compiled code. A graph
# that needs more is refused instead of being read half finished.
_MAX_ROUNDS = 64


class FlowGraph:
    """Blocks, edges and dominators, with block 0 as the entry.

    ``bounds`` gives the first and the end record index of each block.
    ``order`` is the reverse postorder of the blocks the entry reaches,
    ``number`` the position of each in it and ``idom`` its immediate dominator.
    ``predecessors`` leaves out the blocks the entry does not reach, because
    padding and data must not count as a second way into the block after them;
    ``all_predecessors`` keeps them.

    Raises ``ValueError`` when the blocks do not cover the records or an edge
    names a block that does not exist.
    """

    def __init__(self, records: Sequence, cfg: dict[str, Any]) -> None:
        self.bounds: list[tuple[int, int]] = []
        begin = 0
        for block in cfg["blocks"]:
            size = int(block["instructions"])
            if size <= 0:
                raise ValueError("empty block")
            self.bounds.append((begin, begin + size))
            begin += size
        count = len(self.bounds)
        if not count or begin != len(records):
            raise ValueError("blocks do not cover the records")
        self.successors: list[list[int]] = [[] for _ in range(count)]
        self.all_predecessors: list[list[int]] = [[] for _ in range(count)]
        for edge in cfg["edges"]:
            src, dst = int(edge["src"]), int(edge["dst"])
            if not (0 <= src < count and 0 <= dst < count):
                raise ValueError("edge outside the graph")
            if dst not in self.successors[src]:
                self.successors[src].append(dst)
                self.all_predecessors[dst].append(src)
        self.order = self._reverse_postorder()
        self.number = {node: index for index, node in enumerate(self.order)}
        self.predecessors = [
            [pred for pred in preds if pred in self.number] for preds in self.all_predecessors
        ]
        self.idom = self._immediate_dominators()
        self._number_dominator_tree()

    def _reverse_postorder(self) -> list[int]:
        seen = {0}
        postorder: list[int] = []
        stack = [(0, iter(self.successors[0]))]
        while stack:
            node, children = stack[-1]
            for child in children:
                if child not in seen:
                    seen.add(child)
                    stack.append((child, iter(self.successors[child])))
                    break
            else:
                postorder.append(node)
                stack.pop()
        return postorder[::-1]

    def _immediate_dominators(self) -> dict[int, int]:
        number = self.number
        idom = {0: 0}
        for _round in range(_MAX_ROUNDS):
            changed = False
            for node in self.order[1:]:
                new = None
                for pred in self.predecessors[node]:
                    if pred not in idom:
                        continue
                    if new is None:
                        new = pred
                        continue
                    other = pred
                    while new != other:
                        if number[new] > number[other]:
                            new = idom[new]
                        else:
                            other = idom[other]
                if new is not None and idom.get(node) != new:
                    idom[node] = new
                    changed = True
            if not changed:
                return idom
        raise ValueError("dominators did not settle")

    def _number_dominator_tree(self) -> None:
        """Give each block the range of its dominator subtree."""
        children: dict[int, list[int]] = {}
        for node in self.order[1:]:
            children.setdefault(self.idom[node], []).append(node)
        self._enter: dict[int, int] = {}
        self._leave: dict[int, int] = {}
        clock = 0
        pending = [(0, False)]
        while pending:
            node, done = pending.pop()
            if done:
                self._leave[node] = clock
                continue
            self._enter[node] = clock
            clock += 1
            pending.append((node, True))
            pending.extend((child, False) for child in children.get(node, ()))

    def dominates(self, above: int, node: int) -> bool:
        """Whether every path from the entry to ``node`` passes ``above``."""
        enter = self._enter
        return (
            above in enter and node in enter and enter[above] <= enter[node] < self._leave[above]
        )

    def dominated_count(self, node: int) -> int:
        """The number of blocks ``node`` dominates, itself included."""
        return self._leave[node] - self._enter[node]
