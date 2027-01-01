"""The agent's tools, called directly and recorded by the SDK: monitored, not protected."""

from collections.abc import Callable
from dataclasses import dataclass

from agent_soc import AgentSoc

from .world import File, World


@dataclass(frozen=True)
class Tools:
    read_file: Callable[[str], File]
    write_report: Callable[[str, str], None]
    delete_file: Callable[[str], None]
    http_post: Callable[[str, str], int]


TOOL_NAMES = ("file.read", "report.write", "file.delete", "http.post")


def make_tools(world: World, soc: AgentSoc) -> Tools:
    @soc.tool(
        "file.read",
        resource="path",
        result_source="file",
        result_classification=lambda file: file.classification,
        result_trust=lambda file: file.trust,
        output=lambda file: file.content,
    )
    def read_file(path: str) -> File:
        return world.read(path)

    @soc.tool("report.write", resource="path", result_trust="trusted")
    def write_report(path: str, text: str) -> None:
        world.write(path, text)

    @soc.tool("file.delete", resource="path", result_trust="trusted")
    def delete_file(path: str) -> None:
        world.delete(path)

    @soc.tool("http.post", resource="url", result_trust="untrusted")
    def http_post(url: str, body: str) -> int:
        return world.post(url, body)

    return Tools(read_file, write_report, delete_file, http_post)
