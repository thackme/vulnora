import copy
import unittest
from compare_reports import compare, selection


def report(port):
    url = f'http://127.0.0.1:{port}/test.php'
    return {
        'assessment_matrix': [{'reference': 'confirmed:1', 'endpoint': url,
                               'classification': 'confirmed', 'cvss': {'score': 5.3},
                               'evidence': f'request {url} returned marker'}],
        'advisory_review': [{'id': 'CVE-TEST', 'version_status': 'unknown',
                             'reason': f'assessed {url}'}],
        'workflow_outcomes': [{'id': 'workflow1', 'outcome': 'completed', 'findings': 1}],
        'confirmed_findings': [{}], 'potential_findings': [],
        'negative_controls': [{}], 'observations': [{}],
    }


class ComparisonTests(unittest.TestCase):
    def test_ephemeral_loopback_ports_are_ignored(self):
        self.assertTrue(compare(report(12345), report(54321)))

    def test_cvss_changes_fail(self):
        other = copy.deepcopy(report(12345))
        other['assessment_matrix'][0]['cvss']['score'] = 9.8
        self.assertFalse(compare(report(12345), other))

    def test_classification_changes_fail(self):
        other = copy.deepcopy(report(12345))
        other['assessment_matrix'][0]['classification'] = 'potential'
        self.assertFalse(compare(report(12345), other))

    def test_nonlocal_hosts_not_normalized(self):
        other = copy.deepcopy(report(12345))
        other['assessment_matrix'][0]['endpoint'] = 'http://192.168.1.5:12345/test.php'
        self.assertFalse(compare(report(12345), other))

    def test_missing_sections_fail_closed(self):
        with self.assertRaises(ValueError):
            selection({'assessment_matrix': []})

    def test_same_count_changed_finding_evidence_fails(self):
        other = copy.deepcopy(report(12345))
        report_original = report(12345)
        report_original['confirmed_findings'][0] = {'category': 'upload', 'evidence': 'script executed'}
        other['confirmed_findings'][0] = {'category': 'upload', 'evidence': 'script retrieved'}
        self.assertFalse(compare(report_original, other))

    def test_same_count_changed_observation_fails(self):
        original = report(12345)
        other = copy.deepcopy(original)
        original['observations'][0] = {'category': 'session', 'evidence': 'denied'}
        other['observations'][0] = {'category': 'session', 'evidence': 'allowed'}
        self.assertFalse(compare(original, other))

    def test_risk_review_changes_fail(self):
        original = report(12345)
        other = copy.deepcopy(original)
        original['assessment_matrix'][0]['risk_review'] = 'review_required'
        other['assessment_matrix'][0]['risk_review'] = 'rated'
        self.assertFalse(compare(original, other))

    def test_count_changes_fail(self):
        other = copy.deepcopy(report(12345))
        other['observations'].append({})
        self.assertFalse(compare(report(12345), other))


if __name__ == '__main__':
    unittest.main()
