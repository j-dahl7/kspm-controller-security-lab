import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from cleanup_lab import validate_receipt, validate_live

SUB = '00000000-0000-0000-0000-000000000001'
RG = f'/subscriptions/{SUB}/resourceGroups/nls-kspm-scope-20261007'
AKS = RG + '/providers/Microsoft.ContainerService/managedClusters/nls-kspm-scope'
NODE = f'/subscriptions/{SUB}/resourceGroups/MC_lab_nodes_eastus'
RECEIPT = {'subscriptionId': SUB, 'resourceGroupId': RG, 'clusterId': AKS,
           'nodeResourceGroupId': NODE, 'experimentId': 'kspm-test001', 'clusterResourceUid': 'uid-1'}


class CleanupBoundaries(unittest.TestCase):
    def valid_receipt(self, data):
        raw = json.dumps(data).encode()
        return validate_receipt(raw, hashlib.sha256(raw).hexdigest())

    def objects(self):
        tags = {'experiment': 'kspm-test001', 'purpose': 'kspm-controller-scope'}
        return ({'id': RG, 'tags': dict(tags)},
                {'id': AKS, 'tags': dict(tags), 'nodeResourceGroup': 'MC_lab_nodes_eastus', 'resourceUID': 'uid-1'},
                [{'id': AKS}])

    def test_strict_absence_and_zero_mutations(self):
        import cleanup_lab
        with tempfile.TemporaryDirectory() as folder:
            receipt = Path(folder) / 'receipt'
            receipt.write_text(json.dumps(RECEIPT))
            digest = hashlib.sha256(receipt.read_bytes()).hexdigest()
            args = ['cleanup', '--receipt', str(receipt), '--receipt-sha256', digest, '--execute']
            for bad in [0, '', None, 'false', {}, []]:
                for reads in [[bad], [False, bad]]:
                    with patch.object(sys, 'argv', args), patch.object(cleanup_lab, 'az_json', side_effect=[{'id': SUB}, *reads]) as az:
                        with self.assertRaises(RuntimeError):
                            cleanup_lab.main()
                        self.assertFalse(any('delete' in call.args[0] for call in az.call_args_list))

    def test_final_inventory_and_reverse_managed_relationship_are_required(self):
        import cleanup_lab
        managed = {'id': NODE, 'managedBy': AKS}
        group, cluster, resources = self.objects()
        with tempfile.TemporaryDirectory() as folder:
            receipt = Path(folder) / 'receipt'
            receipt.write_text(json.dumps(RECEIPT))
            digest = hashlib.sha256(receipt.read_bytes()).hexdigest()
            args = ['cleanup', '--receipt', str(receipt), '--receipt-sha256', digest, '--execute']
            reads = [{'id': SUB}, True, group, cluster, resources, managed]
            for second in ([group, cluster, resources, {}],
                           [group, cluster, resources, dict(managed, managedBy='other')],
                           [group, cluster, resources + [{'id': 'unexpected'}]]):
                with patch.object(sys, 'argv', args), patch.object(cleanup_lab, 'az_json', side_effect=reads + second) as az:
                    with self.assertRaises(ValueError):
                        cleanup_lab.main()
                    self.assertFalse(any('delete' in call.args[0] for call in az.call_args_list))
            with patch.object(sys, 'argv', args), patch.object(cleanup_lab, 'az_json',
                    side_effect=reads + [group, cluster, resources, managed, None]) as az, patch('builtins.print') as output:
                cleanup_lab.main()
                self.assertEqual([call.args[0][:2] for call in az.call_args_list if 'delete' in call.args[0]],
                                 [['group', 'delete']])
                self.assertEqual(json.loads(output.call_args.args[0])['status'], 'deletion-requested-not-verified')
            self.assertTrue(receipt.is_file())

    def test_expiry_has_no_delete_and_checks_complete_inventory(self):
        src = (Path(__file__).resolve().parents[1] / 'infra/cleanup.bicep').read_text()
        for key in ('resourceUID', 'nextLink', 'intersection(', 'ReviewRequired', 'readerRoleId'):
            self.assertIn(key, src)
        self.assertIn("value\\']),2)", src)
        self.assertNotIn("method: 'DELETE'", src)

    def test_accepts_exact_owned_resources(self):
        self.valid_receipt(RECEIPT)
        validate_live(RECEIPT, *self.objects())

    def test_rejects_edited_receipt(self):
        raw = json.dumps(RECEIPT).encode()
        with self.assertRaises(ValueError):
            validate_receipt(raw + b' ', hashlib.sha256(raw).hexdigest())

    def test_rejects_other_named_group_even_with_matching_hash(self):
        receipt = dict(RECEIPT, resourceGroupId=RG.replace('nls-kspm-scope-20261007', 'production'))
        with self.assertRaises(ValueError):
            self.valid_receipt(receipt)

    def test_rejects_ownership_changes(self):
        for field in ['experiment', 'purpose']:
            group, cluster, resources = self.objects()
            group['tags'][field] = 'different'
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_live(RECEIPT, group, cluster, resources)

    def test_rejects_new_resource_or_replaced_cluster(self):
        group, cluster, resources = self.objects()
        resources.append({'id': RG + '/providers/Microsoft.Storage/storageAccounts/unrelated'})
        with self.assertRaises(ValueError):
            validate_live(RECEIPT, group, cluster, resources)
        group, cluster, resources = self.objects()
        cluster['resourceUID'] = 'different'
        with self.assertRaises(ValueError):
            validate_live(RECEIPT, group, cluster, resources)

    def test_rejects_managed_group_mismatch(self):
        group, cluster, resources = self.objects()
        cluster['nodeResourceGroup'] = 'unrelated'
        with self.assertRaises(ValueError):
            validate_live(RECEIPT, group, cluster, resources)

    def test_accepts_only_recorded_owned_cleanup_workflow(self):
        workflow_id = RG + '/providers/Microsoft.Logic/workflows/kspm-expiry-cleanup'
        receipt = dict(RECEIPT, cleanupWorkflowId=workflow_id)
        self.valid_receipt(receipt)
        group, cluster, resources = self.objects()
        workflow = {'id': workflow_id, 'tags': {'experiment': 'kspm-test001', 'purpose': 'kspm-controller-scope'}}
        resources.append(workflow)
        validate_live(receipt, group, cluster, resources)
        workflow['tags']['experiment'] = 'another-task'
        with self.assertRaises(ValueError):
            validate_live(receipt, group, cluster, resources)


if __name__ == '__main__':
    unittest.main()
