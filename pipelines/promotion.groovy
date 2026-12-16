import groovy.json.JsonSlurperClassic
import groovy.json.JsonOutput
import jenkins.model.Jenkins

@NonCPS
def approvedBuildMetadata(String number) {
    if (!(number ==~ /[1-9][0-9]*/)) throw new IllegalArgumentException('Invalid trusted build number')
    def build = Jenkins.get().getItemByFullName('trusted-delivery').getBuildByNumber(number.toInteger())
    if (build == null || build.getResult() != hudson.model.Result.SUCCESS || build.isBuilding()) {
        throw new IllegalArgumentException('Promotion requires a completed successful trusted-delivery build')
    }
    def text = build.getArtifactManager().root().child('reports/release.json').open().getText('UTF-8')
    def metadata = new JsonSlurperClassic().parseText(text)
    if (metadata.job != 'trusted-delivery' || metadata.build.toString() != number || metadata.gates_passed != true) {
        throw new IllegalArgumentException('Untrusted promotion metadata')
    }
    return metadata
}

def release = approvedBuildMetadata(params.TRUSTED_BUILD)
stage('13 Production approval') {
    echo 'CNLAB_EVENT ' + JsonOutput.toJson([event:'production_approval_requested', job:env.JOB_NAME, build:env.BUILD_NUMBER, trusted_build:params.TRUSTED_BUILD, image:release.image])
    def answer = input(id:'release', message:"Promote trusted build ${params.TRUSTED_BUILD}, commit ${release.commit}, artifact ${release.image}?", ok:'Approve release', submitter:'release-approver', submitterParameter:'APPROVER')
    def actor = answer instanceof Map ? answer.APPROVER : answer.toString()
    if (actor != 'release-approver') error('Named release approver is required')
    echo 'CNLAB_EVENT ' + JsonOutput.toJson([event:'production_approved', identity:actor, job:env.JOB_NAME, build:env.BUILD_NUMBER, image:release.image])
}
node('production') {
    deleteDir()
    writeFile file:'reports/release.json', text:JsonOutput.toJson(release)
    try {
        stage('Production artifact integrity') { sh 'python /opt/control/pipelines/work.py integrity' }
        stage('14 Production deployment') { sh 'python /opt/control/pipelines/work.py deploy production' }
        stage('15 Deployment verification') { sh 'python /opt/control/pipelines/work.py integration production' }
    } finally {
        archiveArtifacts artifacts:'reports/**', allowEmptyArchive:true, fingerprint:true
    }
}
