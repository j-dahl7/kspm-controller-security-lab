targetScope = 'resourceGroup'

param experimentId string
param expiresUtc string
@minLength(1)
param clusterResourceUid string

// The expiry workflow can only observe. Manual cleanup requires the signed-off receipt.
var readerRoleId = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
var clusterId = resourceId('Microsoft.ContainerService/managedClusters', 'nls-kspm-scope')
var workflowId = resourceId('Microsoft.Logic/workflows', 'kspm-expiry-cleanup')
var clusterUri = uri(environment().resourceManager, '${clusterId}?api-version=2025-05-01')
var inventoryUri = uri(environment().resourceManager, '${resourceGroup().id}/resources?api-version=2021-04-01')

var groupUri = uri(environment().resourceManager, '${resourceGroup().id}?api-version=2021-04-01')

resource cleanup 'Microsoft.Logic/workflows@2019-05-01' = {
  name: 'kspm-expiry-cleanup'
  location: resourceGroup().location
  identity: { type: 'SystemAssigned' }
  tags: {
    experiment: experimentId
    purpose: 'kspm-controller-scope'
    expiresUtc: expiresUtc
  }
  properties: {
    state: 'Enabled'
    definition: {
      '$schema': 'https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#'
      contentVersion: '1.0.0.0'
      parameters: {}
      triggers: {
        Expiry: {
          type: 'Recurrence'
          recurrence: {
            frequency: 'Hour'
            interval: 1
            startTime: expiresUtc
          }
        }
      }
      actions: {
        Read_owned_group: {
          type: 'Http'
          inputs: {
            method: 'GET'
            uri: groupUri
            authentication: {
              type: 'ManagedServiceIdentity'
              audience: environment().resourceManager
            }
          }
          runAfter: {}
        }
        Read_cluster: {
          type: 'Http'
          inputs: {
            method: 'GET'
            uri: clusterUri
            authentication: {
              type: 'ManagedServiceIdentity'
              audience: environment().resourceManager
            }
          }
          runAfter: {}
        }
        Read_inventory: {
          type: 'Http'
          inputs: {
            method: 'GET'
            uri: inventoryUri
            authentication: {
              type: 'ManagedServiceIdentity'
              audience: environment().resourceManager
            }
          }
          runAfter: {}
        }
        Verify_ownership_and_deadline: {
          type: 'If'
          expression: '@and(equals(body(\'Read_cluster\')?[\'properties\']?[\'resourceUID\'],\'${clusterResourceUid}\'),equals(toLower(body(\'Read_cluster\')?[\'id\']),toLower(\'${clusterId}\')),equals(body(\'Read_cluster\')?[\'tags\']?[\'experiment\'],\'${experimentId}\'),empty(body(\'Read_inventory\')?[\'nextLink\']),equals(length(body(\'Read_inventory\')?[\'value\']),2),equals(length(intersection(createArray(toLower(body(\'Read_inventory\')?[\'value\'][0]?[\'id\']),toLower(body(\'Read_inventory\')?[\'value\'][1]?[\'id\'])),createArray(toLower(\'${clusterId}\'),toLower(\'${workflowId}\')))),2),equals(toLower(body(\'Read_owned_group\')?[\'id\']),toLower(\'${resourceGroup().id}\')),equals(body(\'Read_owned_group\')?[\'tags\']?[\'experiment\'],\'${experimentId}\'),equals(body(\'Read_owned_group\')?[\'tags\']?[\'purpose\'],\'kspm-controller-scope\'),equals(body(\'Read_owned_group\')?[\'tags\']?[\'expiresUtc\'],\'${expiresUtc}\'),greaterOrEquals(ticks(utcNow()),ticks(\'${expiresUtc}\')))'
          actions: {
            Review_due: {
              type: 'Compose'
              inputs: 'Expiry reached. Verify the private receipt and run reviewed manual cleanup.'
              runAfter: {}
            }
          }
          else: {
            actions: {
              Stop_for_review: {
                type: 'Terminate'
                inputs: {
                  runStatus: 'Failed'
                  runError: {
                    code: 'ReviewRequired'
                    message: 'Inventory, UID, ownership or deadline mismatch. Review manually.'
                  }
                }
                runAfter: {}
              }
            }
          }
          runAfter: {
            Read_owned_group: ['Succeeded']
            Read_cluster: ['Succeeded']
            Read_inventory: ['Succeeded']
          }
        }
      }
      outputs: {}
    }
  }
}

resource cleanupPermission 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, cleanup.id, readerRoleId)
  properties: {
    principalId: cleanup.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', readerRoleId)
  }
}

output cleanupId string = cleanup.id
output scheduledUtc string = expiresUtc
