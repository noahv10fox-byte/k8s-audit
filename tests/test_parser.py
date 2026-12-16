import json

from k8s_audit.parser import ParsedK8s, merge, parse_text


def pod(name: str, containers: list[dict[str, object]] | None = None) -> dict[str, object]:
    return {
        "kind": "Pod",
        "metadata": {"name": name},
        "spec": {"containers": containers or [{"name": "app"}]},
    }


def test_parse_pod_deployment_cronjob_and_list() -> None:
    document = {
        "kind": "List",
        "items": [
            pod("standalone"),
            {
                "kind": "Deployment",
                "metadata": {"name": "web", "namespace": "prod"},
                "spec": {"template": {"spec": {"containers": [{"name": "nginx"}]}}},
            },
            {
                "kind": "CronJob",
                "metadata": {"name": "nightly", "namespace": "jobs"},
                "spec": {
                    "jobTemplate": {
                        "spec": {"template": {"spec": {"containers": [{"name": "task"}]}}}
                    }
                },
            },
            {"kind": "Service", "metadata": {"name": "api"}},
        ],
    }
    parsed = parse_text(json.dumps(document), source="k8s.json")
    assert [workload.name for workload in parsed.workloads] == ["standalone", "web", "nightly"]
    assert [workload.kind for workload in parsed.workloads] == ["Pod", "Deployment", "CronJob"]
    assert parsed.workloads[0].namespace == "default"
    assert parsed.workloads[1].namespace == "prod"
    assert parsed.workloads[2].pod_spec["containers"] == [{"name": "task"}]
    assert parsed.ignored_objects == 1
    assert parsed.malformed_lines == []


def test_parse_array_and_ndjson_with_errors() -> None:
    text = "\n".join(
        [
            json.dumps({"kind": "Pod", "metadata": {"name": "one"}, "spec": {"containers": []}}),
            "broken",
            json.dumps(
                {
                    "kind": "List",
                    "items": [
                        pod("two"),
                        {"kind": "ConfigMap", "metadata": {"name": "cfg"}},
                        {"kind": "Pod", "metadata": {}, "spec": {}},
                    ],
                }
            ),
            "12",
        ]
    )
    parsed = parse_text(text, source="objects.jsonl")
    assert [workload.name for workload in parsed.workloads] == ["one", "two"]
    assert parsed.ignored_objects == 1
    assert len(parsed.malformed_lines) == 3


def test_parse_list_bad_items_and_bad_objects() -> None:
    bad_list = parse_text('{"kind": "List", "items": {}}', source="bad.json")
    assert bad_list.workloads == []
    assert bad_list.malformed_lines[0][2] == "List items is not a list"

    parsed = parse_text(
        json.dumps(
            [
                {"metadata": {"name": "no-kind"}},
                {"kind": "Deployment", "metadata": {"name": "no-spec"}},
                "string",
            ]
        ),
        source="array.json",
    )
    assert parsed.workloads == []
    assert len(parsed.malformed_lines) == 3
    assert parse_text("   ").workloads == []


def test_merge_combines_workloads_and_counts() -> None:
    target = ParsedK8s()
    merge(target, parse_text(json.dumps(pod("a")), source="a"))
    merge(
        target,
        parse_text(json.dumps({"kind": "Service", "metadata": {"name": "s"}}), source="b"),
    )
    assert len(target.workloads) == 1
    assert target.ignored_objects == 1
