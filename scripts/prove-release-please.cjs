const assert = require('node:assert/strict');
const fs = require('node:fs');
require("release-please");

const {parseConventionalCommits} = require('release-please/build/src/commit');
const {Manifest} = require('release-please/build/src/manifest');
const {Go} = require('release-please/build/src/strategies/go');
const {Version} = require('release-please/build/src/version');
const {TagName} = require('release-please/build/src/util/tag-name');
const github = {repository: {owner:'Kevin-Umali',repo:'repyy'}, getFileContentsOnBranch: async path => ({parsedContent: fs.readFileSync(path,'utf8')})};
(async()=>{
 const config=JSON.parse(fs.readFileSync('release-please-config.json'));
 const strategy=new Go({github,targetBranch:'main',path:'.',...{changelogPath:config.packages['.']['changelog-path'],extraFiles:config.packages['.']['extra-files'],includeComponentInTag:false}});
 const latest={tag:new TagName(Version.parse('0.8.0')),sha:'0'.repeat(40),notes:''};
 const commits=[{sha:'a'.repeat(40),message:'feat: add release fixture',files:['internal/app/app.go']}];
 const first=await strategy.buildReleasePullRequest(parseConventionalCommits(commits),latest,false,["autorelease: pending"]);
 commits.unshift({sha:'b'.repeat(40),message:'fix: repair release fixture',files:['internal/app/app.go']});
 const second=await strategy.buildReleasePullRequest(parseConventionalCommits(commits),latest,false,["autorelease: pending"]);
 let stored, creates=0, updates=0;
 github.pullRequestIterator = async function* (branch,state) { if(state === 'OPEN' && stored) yield stored; };
 github.createPullRequest = async function(pr) { creates++; stored={...pr,number:123}; return 123; };
 github.updatePullRequest = async function(number,pr) { updates++; assert.equal(number,123); stored={...stored,body:pr.body.toString()}; return number; };
 const manifest=new Manifest(github,'main',{'.':{releaseType:'go'}},{'.':Version.parse('0.8.0')});
 let candidate=first;
 // Candidate building uses the real strategy above; GitHub history and transport stay offline.
 manifest.buildPullRequests=async()=>[candidate];
 assert.deepEqual(await manifest.createPullRequests(),[123]);
 candidate=second;
 assert.deepEqual(await manifest.createPullRequests(),[123]);
 assert.equal(creates,1); assert.equal(updates,1);
 assert.match(stored.body,/add release fixture/); assert.match(stored.body,/repair release fixture/);
 assert.equal(first.headRefName,second.headRefName);
 assert.equal(second.headRefName,'release-please--branches--main');
 assert.match(second.body.toString(),/add release fixture/);
 assert.match(second.body.toString(),/repair release fixture/);
 const make=second.updates.find(x=>x.path==='Makefile');
 const updated=make.updater.updateContent(fs.readFileSync('Makefile','utf8'));
 assert.match(updated,/^VERSION \?= 0\.9\.0$/m);
 const cli=second.updates.find(x=>x.path==='cmd/repyy/main.go').updater.updateContent(fs.readFileSync('cmd/repyy/main.go','utf8'));
 assert.match(cli,/const developmentVersion = "0\.9\.0"/);
 assert.match(cli,/var version = developmentVersion \+ "-dev"/);
 const changelog=second.updates.find(x=>x.path==='site/CHANGELOG.md').updater.updateContent(fs.readFileSync('site/CHANGELOG.md','utf8'));
 assert.match(changelog,/^## \[0\.9\.0\]/m);

 console.log('PASS: two successive conventional commits create one PR then update the same number with both notes; Makefile and changelog update to 0.9.0');
})().catch(e=>{console.error(e);process.exit(1)});
