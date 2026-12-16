import jenkins.model.Jenkins
import hudson.model.*
import hudson.security.*
import hudson.slaves.*
import org.jenkinsci.plugins.workflow.job.WorkflowJob
import org.jenkinsci.plugins.workflow.job.properties.DisableConcurrentBuildsJobProperty
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition
import groovy.json.JsonSlurper

def j = Jenkins.get()
j.setNumExecutors(0)
j.setSlaveAgentPort(-1) // WebSocket agents; no host agent TCP listener.
j.setSystemMessage('Dedicated local synthetic CI/CD security lab. Production requires release-approver.')
def realm = new HudsonPrivateSecurityRealm(false)
def authorization = new ProjectMatrixAuthorizationStrategy()
['operator', 'ci-builder', 'contributor', 'release-approver', 'observer'].each { name ->
    def data = new JsonSlurper().parse(new File("/run/lab/users/${name}.json"))
    realm.createAccount(name, data.password)
    authorization.add(Jenkins.READ, name)
    authorization.add(Job.READ, name)
    authorization.add(hudson.model.View.READ, name)
}
authorization.add(Jenkins.ADMINISTER, 'operator')
j.setSecurityRealm(realm)
j.setAuthorizationStrategy(authorization)
['build', 'contributor', 'development', 'production'].each { name ->
    def node = j.getNode(name)
    if (node == null) {
        node = new DumbSlave(name, '/home/agent', new JNLPLauncher())
        node.setNumExecutors(1)
        node.setMode(Node.Mode.EXCLUSIVE)
        node.setLabelString(name)
        node.setRetentionStrategy(new RetentionStrategy.Always())
        j.addNode(node)
    }
    new File("/run/lab/agents/${name}/agent-secret").text = node.toComputer().getJnlpMac()
}
def definitions = [
    'trusted-delivery': ['delivery.groovy', ['ci-builder'], [new StringParameterDefinition('RUN_ID', 'manual', 'Correlation identifier')]],
    'contributor-change': ['contributor.groovy', ['ci-builder','contributor'], [new StringParameterDefinition('RUN_ID', 'manual', 'Correlation identifier')]],
    'scanner-gate-canary': ['scanner-canary.groovy', ['ci-builder'], [new StringParameterDefinition('RUN_ID', 'manual', 'Correlation identifier')]],
    'development-boundary': ['development-boundary.groovy', ['ci-builder'], [new StringParameterDefinition('RUN_ID', 'manual', 'Correlation identifier')]],
    'promote-production': ['promotion.groovy', ['ci-builder','release-approver'], [new StringParameterDefinition('TRUSTED_BUILD', '', 'Successful trusted-delivery build number')]],
    'artifact-mismatch-canary': ['artifact-canary.groovy', ['ci-builder'], [new StringParameterDefinition('TRUSTED_BUILD', '', 'Successful trusted-delivery build number')]],
]
definitions.each { name, settings ->
    def job = j.getItem(name)
    if (job == null) job = j.createProject(WorkflowJob, name)
    job.setDefinition(new CpsFlowDefinition(new File('/opt/lab/pipelines/' + settings[0]).text, false))
    job.addProperty(new DisableConcurrentBuildsJobProperty())
    job.addProperty(new ParametersDefinitionProperty(settings[2]))
    def permissions = new AuthorizationMatrixProperty()
    settings[1].each { user -> permissions.add(Job.BUILD, user) }
    job.addProperty(permissions)
    job.setBuildDiscarder(new hudson.tasks.LogRotator(-1, 15, -1, 15))
    job.save()
}
j.save()
println('CNLAB: controller executors disabled, four scoped agents and six fixed pipeline jobs provisioned.')
