"""Structural checks on the n8n export. They do not replace an import into a real n8n instance."""

import json
import unittest
from pathlib import Path

from triage.schema import PORTAL_NOTICE_DE

WORKFLOW = Path(__file__).resolve().parent.parent / "n8n-workflow.json"
WEBHOOK, API, SWITCH = "Webhook: Ticket Intake", "HTTP Request: Triage API", "Switch: Route or Escalate"
DUTY, OFFICE = "Alert Duty Contact (110/112)", "Assign Municipal Office Queue"
CLERK, RESPOND = "Human Clerk Review Queue", "Respond to Webhook"


class N8nExportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = WORKFLOW.read_text(encoding="utf-8")
        cls.flow = json.loads(cls.raw)
        cls.nodes = {n["name"]: n for n in cls.flow["nodes"]}

    def targets(self, name):
        return [[link["node"] for link in output] for output in self.flow["connections"][name]["main"]]

    def test_nodes_and_links(self):
        self.assertEqual(set(self.nodes), {WEBHOOK, API, SWITCH, DUTY, OFFICE, CLERK, RESPOND})
        self.assertEqual(len({n["id"] for n in self.flow["nodes"]}), 7)
        for node in self.flow["nodes"]:
            self.assertLessEqual({"id", "name", "type", "typeVersion", "position", "parameters"}, set(node))
        self.assertEqual(self.targets(WEBHOOK), [[API]])
        self.assertEqual(self.targets(API), [[SWITCH], [CLERK]])  # second output: API failure
        self.assertEqual(self.targets(SWITCH), [[DUTY], [OFFICE], [CLERK]])
        for queue in (DUTY, OFFICE, CLERK):
            self.assertEqual(self.targets(queue), [[RESPOND]])

    def test_failures_and_unknown_results_reach_a_person(self):
        self.assertEqual(self.nodes[API]["onError"], "continueErrorOutput")
        switch = self.nodes[SWITCH]["parameters"]
        self.assertEqual([r["outputKey"] for r in switch["rules"]["values"]], ["safety", "route"])
        self.assertEqual(switch["options"]["fallbackOutput"], "extra")

    def test_intake_is_authenticated_and_no_secret_is_exported(self):
        self.assertEqual(self.nodes[WEBHOOK]["parameters"]["authentication"], "headerAuth")
        header = self.nodes[API]["parameters"]["headerParameters"]["parameters"][0]
        self.assertEqual(header, {"name": "X-API-Key", "value": "={{ $env.TRIAGE_API_KEY }}"})
        self.assertNotIn("credentials", self.raw.replace("credential after import", ""))

    def test_n8n_does_not_keep_the_original_text(self):
        settings = self.flow["settings"]
        self.assertEqual((settings["saveDataSuccessExecution"], settings["saveDataErrorExecution"]), ("none", "none"))
        self.assertFalse(settings["saveManualExecutions"] or settings["saveExecutionProgress"])
        for name in (SWITCH, DUTY, OFFICE, CLERK, RESPOND):
            self.assertNotIn("body", json.dumps(self.nodes[name]["parameters"]).replace("responseBody", ""))

    def test_reply_always_carries_the_emergency_notice(self):
        self.assertIn(PORTAL_NOTICE_DE, self.nodes[RESPOND]["parameters"]["responseBody"])


if __name__ == "__main__":
    unittest.main()
