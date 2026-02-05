const vscode = require('vscode');
const path = require('path');
const fs = require('fs');
const ContextManager = require('./contextManager');
const SecurityAnalyzer = require('./securityAnalyzer');

class PreSecAIViewProvider {
    constructor(context) {
        this.context = context;
        this._view = null;
        this.contextManager = new ContextManager();
        this.securityAnalyzer = new SecurityAnalyzer();
        this.analysisHistory = [];
    }

    resolveWebviewView(webviewView, _context, _token) {
        this._view = webviewView;

        webviewView.webview.options = {
            enableScripts: true,
            localResourceRoots: [
                vscode.Uri.file(path.join(this.context.extensionPath, 'media'))
            ]
        };

        webviewView.webview.html = this._getHtmlContent(webviewView.webview);

        webviewView.webview.onDidReceiveMessage(async (message) => {
            await this.handleMessage(message);
        });

        // Initialize
        this.initialize();
    }

    async handleMessage(message) {
        switch (message.command) {
            case 'analyzeCode':
                await this.analyzeCurrentFile();
                break;
            case 'scanProject':
                await this.scanProject();
                break;
            case 'updateContext':
                await this.updateTaskContext(message.context);
                break;
            case 'fetchContext':
                await this.fetchAndUpdateContext(message.source);
                break;
            case 'viewFix':
                await this.showFixDetails(message.cveId, message.suggestion);
                break;
            case 'applyFix':
                await this.applyFix(message.fixDetails);
                break;
            case 'exportReport':
                await this.exportSecurityReport();
                break;
            case 'clearHistory':
                this.clearHistory();
                break;
        }
    }

    async initialize() {
        // Auto-detect context
        const autoContext = await this.contextManager.autoDetectContext();
        this.updateContextUI();

        // Auto-analyze if configured
        const config = vscode.workspace.getConfiguration('presecAI');
        if (config.get('autoScan', true)) {
            setTimeout(() => this.analyzeCurrentFile(), 1000);
        }
    }

    async analyzeCurrentFile() {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
            vscode.window.showWarningMessage('Open a file to analyze');
            return;
        }

        const document = editor.document;
        const code = document.getText();
        const language = document.languageId;
        const fileName = path.basename(document.fileName);

        vscode.window.withProgress({
            location: { viewId: 'presecAIView' },
            title: `Analyzing ${fileName}...`,
            cancellable: true
        }, async (progress) => {
            progress.report({ increment: 0 });

            // Get current context
            const context = this.contextManager.getCurrentContext();

            progress.report({ increment: 30 });

            // Analyze security
            const analysisResult = this.securityAnalyzer.analyzeCode(code, language, fileName);
            analysisResult.context = this.contextManager.generateSmartSummary(context);
            analysisResult.fileName = fileName;
            analysisResult.language = language;

            progress.report({ increment: 70 });

            // Save to history
            this.analysisHistory.unshift(analysisResult);
            if (this.analysisHistory.length > 20) {
                this.analysisHistory.pop();
            }

            progress.report({ increment: 100 });

            // Update UI
            this.updateAnalysisUI(analysisResult);

            // Show notification
            const vulnCount = analysisResult.vulnerabilities.length;
            if (vulnCount > 0) {
                vscode.window.showWarningMessage(
                    `Found ${vulnCount} security issue${vulnCount > 1 ? 's' : ''} in ${fileName}`,
                    'View Details'
                ).then(selection => {
                    if (selection === 'View Details') {
                        vscode.commands.executeCommand('workbench.view.extension.presecAIContainer');
                    }
                });
            } else {
                vscode.window.showInformationMessage(`${fileName} passed security analysis!`);
            }
        });
    }

    async scanProject() {
        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (!workspaceFolders) {
            vscode.window.showWarningMessage('Open a workspace folder to scan');
            return;
        }

        vscode.window.withProgress({
            location: { viewId: 'presecAIView' },
            title: "Scanning project for vulnerabilities...",
            cancellable: true
        }, async (progress, token) => {
            progress.report({ increment: 0, message: "Preparing scan..." });

            const allVulnerabilities = [];
            const allSuggestions = [];
            const scannedFiles = [];

            // Get all files in workspace
            const workspacePath = workspaceFolders[0].uri.fsPath;
            const files = await this.getSourceFiles(workspacePath);

            progress.report({ increment: 10, message: `Found ${files.length} files to scan` });

            let scannedCount = 0;
            for (const file of files) {
                if (token.isCancellationRequested) {
                    break;
                }

                try {
                    const content = fs.readFileSync(file, 'utf8');
                    const language = this.getLanguageFromExtension(file);
                    const fileName = path.relative(workspacePath, file);

                    const analysis = this.securityAnalyzer.analyzeCode(content, language, fileName);

                    allVulnerabilities.push(...analysis.vulnerabilities);
                    allSuggestions.push(...analysis.suggestions);
                    scannedFiles.push(fileName);

                    scannedCount++;
                    progress.report({
                        increment: 80 / files.length,
                        message: `Scanned ${scannedCount}/${files.length} files`
                    });

                } catch (error) {
                    console.error(`Error scanning ${file}:`, error);
                }
            }

            // Generate combined report
            const combinedReport = {
                vulnerabilities: allVulnerabilities,
                suggestions: allSuggestions,
                cveLookup: this.securityAnalyzer.getRelevantCVEs(allVulnerabilities),
                metrics: this.securityAnalyzer.calculateMetrics(allVulnerabilities),
                context: this.contextManager.getCurrentContext(),
                scannedFiles: scannedFiles.length,
                timestamp: new Date().toISOString(),
                type: 'full-scan'
            };

            progress.report({ increment: 100, message: "Analysis complete!" });

            // Update UI
            this.updateAnalysisUI(combinedReport);

            // Save to history
            this.analysisHistory.unshift(combinedReport);

            // Show results
            const vulnCount = allVulnerabilities.length;
            if (vulnCount > 0) {
                vscode.window.showErrorMessage(
                    `Project scan found ${vulnCount} security issues across ${scannedFiles.length} files`,
                    'View Report', 'Export Report'
                ).then(selection => {
                    if (selection === 'View Report') {
                        vscode.commands.executeCommand('workbench.view.extension.presecAIContainer');
                    } else if (selection === 'Export Report') {
                        this.exportSecurityReport(combinedReport);
                    }
                });
            } else {
                vscode.window.showInformationMessage(
                    `Security scan passed! No issues found in ${scannedFiles.length} files.`,
                    'View Report'
                );
            }
        });
    }

    async getSourceFiles(workspacePath) {
        const sourceExtensions = [
            '.js', '.ts', '.jsx', '.tsx', '.py', '.java', '.php', '.rb',
            '.go', '.rs', '.cpp', '.c', '.cs', '.html', '.css', '.scss',
            '.json', '.yml', '.yaml', '.xml', '.sql', '.sh'
        ];

        const files = [];

        function traverseDirectory(dir) {
            try {
                const items = fs.readdirSync(dir);
                for (const item of items) {
                    const fullPath = path.join(dir, item);
                    const stat = fs.statSync(fullPath);

                    if (stat.isDirectory()) {
                        // Skip common excluded directories
                        if (!['node_modules', '.git', 'dist', 'build', '.vscode'].includes(item)) {
                            traverseDirectory(fullPath);
                        }
                    } else if (stat.isFile()) {
                        const ext = path.extname(item).toLowerCase();
                        if (sourceExtensions.includes(ext)) {
                            files.push(fullPath);
                        }
                    }
                }
            } catch (error) {
                console.error('Error traversing directory:', error);
            }
        }

        traverseDirectory(workspacePath);
        return files;
    }

    getLanguageFromExtension(filePath) {
        const extension = path.extname(filePath).toLowerCase();
        const languageMap = {
            '.js': 'javascript',
            '.ts': 'typescript',
            '.jsx': 'javascript',
            '.tsx': 'typescript',
            '.py': 'python',
            '.java': 'java',
            '.php': 'php',
            '.rb': 'ruby',
            '.go': 'go',
            '.rs': 'rust',
            '.cpp': 'cpp',
            '.c': 'c',
            '.cs': 'csharp',
            '.html': 'html',
            '.css': 'css',
            '.scss': 'scss',
            '.json': 'json',
            '.yml': 'yaml',
            '.yaml': 'yaml',
            '.xml': 'xml',
            '.sql': 'sql',
            '.sh': 'shell'
        };

        return languageMap[extension] || 'generic';
    }

    async updateTaskContext(contextText) {
        if (!contextText.trim()) {
            vscode.window.showWarningMessage('Please enter some context');
            return;
        }

        vscode.window.withProgress({
            location: { viewId: 'presecAIView' },
            title: "Analyzing context...",
            cancellable: false
        }, async (progress) => {
            progress.report({ increment: 0, message: "Extracting information..." });

            const extractedContext = await this.contextManager.extractContextFromText(contextText);
            const smartContext = this.contextManager.generateSmartSummary(extractedContext);

            progress.report({ increment: 100, message: "Context updated!" });

            this.updateContextUI();

            vscode.window.showInformationMessage(
                `Context updated: ${smartContext.smartSummary}`,
                'View Context'
            );
        });
    }

    async fetchAndUpdateContext(source) {
        vscode.window.withProgress({
            location: { viewId: 'presecAIView' },
            title: "Detecting context...",
            cancellable: false
        }, async (progress) => {
            progress.report({ increment: 0 });

            const context = await this.contextManager.autoDetectContext();

            progress.report({ increment: 100 });

            this.updateContextUI();

            vscode.window.showInformationMessage(
                `Context detected from ${context.source}`,
                'View Details'
            );
        });
    }

    async showFixDetails(cveId, suggestion) {
        const panel = vscode.window.createWebviewPanel(
            'fixDetails',
            `Fix Details - ${cveId}`,
            vscode.ViewColumn.Beside,
            { enableScripts: true }
        );

        const fixContent = this.generateFixContent(cveId, suggestion);
        panel.webview.html = fixContent;
    }

    generateFixContent(cveId, suggestion) {
        return `
            <html>
            <head>
                <style>
                    body {
                        background-color: #1e1e1e;
                        color: #d4d4d4;
                        padding: 20px;
                        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                    }
                    h2 { color: #4fc3f7; }
                    h3 { color: #d7ba7d; }
                    pre {
                        background-color: #252526;
                        padding: 15px;
                        border-radius: 5px;
                        overflow-x: auto;
                        border-left: 4px solid #569cd6;
                    }
                    code { color: #d4d4d4; font-family: Consolas, Monaco, monospace; }
                    .bad { color: #f48771; }
                    .good { color: #89d185; }
                    .actions { margin-top: 20px; }
                    button {
                        background-color: #0e639c;
                        color: white;
                        border: none;
                        padding: 10px 20px;
                        border-radius: 4px;
                        cursor: pointer;
                        margin-right: 10px;
                    }
                </style>
            </head>
            <body>
                <h2>🛠️ Fix for ${cveId}</h2>
                <p><strong>${suggestion}</strong></p>
                
                <h3>📋 Problem</h3>
                <p>This vulnerability allows attackers to execute malicious code or access unauthorized data.</p>
                
                <h3>🔧 Solution</h3>
                <pre><code>
// ❌ Vulnerable code:
query = "SELECT * FROM users WHERE id = " + user_id;

// ✅ Secure code:
query = "SELECT * FROM users WHERE id = ?"
cursor.execute(query, (user_id,))
                </code></pre>
                
                <h3>📚 Additional Resources</h3>
                <ul>
                    <li><a href="https://owasp.org/www-community/attacks/SQL_Injection">OWASP SQL Injection</a></li>
                    <li><a href="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html">SQL Injection Prevention Cheat Sheet</a></li>
                </ul>
                
                <div class="actions">
                    <button onclick="applyFix()">Apply Fix Automatically</button>
                    <button onclick="copyFix()">Copy Fix to Clipboard</button>
                </div>
                
                <script>
                    function applyFix() {
                        vscode.postMessage({ command: 'applyFix', cveId: '${cveId}' });
                    }
                    function copyFix() {
                        const fixCode = document.querySelector('pre code').innerText;
                        navigator.clipboard.writeText(fixCode);
                        alert('Fix copied to clipboard!');
                    }
                    
                    const vscode = acquireVsCodeApi();
                </script>
            </body>
            </html>
        `;
    }

    async applyFix(fixDetails) {
        // Implementation for auto-fixing would go here
        vscode.window.showInformationMessage('Auto-fix feature would be implemented here');
    }

    async exportSecurityReport(report = null) {
        const currentReport = report || this.analysisHistory[0];
        if (!currentReport) {
            vscode.window.showWarningMessage('No analysis to export');
            return;
        }

        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (!workspaceFolders) return;

        const workspacePath = workspaceFolders[0].uri.fsPath;
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const fileName = `security-report-${timestamp}.json`;
        const filePath = path.join(workspacePath, fileName);

        try {
            fs.writeFileSync(filePath, JSON.stringify(currentReport, null, 2));
            vscode.window.showInformationMessage(
                `Report exported to ${fileName}`,
                'Open File'
            ).then(selection => {
                if (selection === 'Open File') {
                    vscode.window.showTextDocument(vscode.Uri.file(filePath));
                }
            });
        } catch (error) {
            vscode.window.showErrorMessage(`Failed to export report: ${error.message}`);
        }
    }

    clearHistory() {
        this.analysisHistory = [];
        vscode.window.showInformationMessage('Analysis history cleared');
    }

    updateContextUI() {
        if (this._view) {
            const context = this.contextManager.getCurrentContext();
            const smartContext = this.contextManager.generateSmartSummary(context);

            this._view.webview.postMessage({
                command: 'updateContextUI',
                data: smartContext
            });
        }
    }

    updateAnalysisUI(analysisResult) {
        if (this._view) {
            this._view.webview.postMessage({
                command: 'updateAnalysis',
                data: analysisResult
            });
        }
    }

    _getHtmlContent(webview) {
        const htmlPath = path.join(this.context.extensionPath, 'index.html');
        let html = fs.readFileSync(htmlPath, 'utf8');

        // Get the actual URI for the CSS file
        const cssPathOnDisk = vscode.Uri.file(
            path.join(this.context.extensionPath, 'media', 'styles.css')
        );

        // Convert to a URI the webview can use
        const cssUri = webview.asWebviewUri(cssPathOnDisk);

        // Replace the CSS link in the HTML
        html = html.replace(
            '<link rel="stylesheet" href="./media/styles.css">',
            `<link rel="stylesheet" href="${cssUri}">`
        );

        return html;
    }
}

function activate(context) {
    const provider = new PreSecAIViewProvider(context);

    context.subscriptions.push(
        vscode.window.registerWebviewViewProvider('presecAIView', provider)
    );

    // Register commands
    const commands = [
        vscode.commands.registerCommand('presec-ai.analyzeCurrentFile', () => {
            provider.analyzeCurrentFile();
        }),
        vscode.commands.registerCommand('presec-ai.scanProject', () => {
            provider.scanProject();
        }),
        vscode.commands.registerCommand('presec-ai.openUI', () => {
            vscode.commands.executeCommand('workbench.view.extension.presecAIContainer');
        }),
        vscode.commands.registerCommand('presec-ai.fixAll', () => {
            vscode.window.showInformationMessage('Auto-fix feature coming soon!');
        }),
        vscode.commands.registerCommand('presec-ai.exportReport', () => {
            provider.exportSecurityReport();
        })
    ];

    context.subscriptions.push(...commands);

    // Status bar item
    const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
    statusBar.text = '$(shield) PreSec AI';
    statusBar.tooltip = 'Security Analysis';
    statusBar.command = 'presec-ai.openUI';
    statusBar.show();
    context.subscriptions.push(statusBar);

    // Auto-scan on file save
    const disposable = vscode.workspace.onDidSaveTextDocument((document) => {
        const config = vscode.workspace.getConfiguration('presecAI');
        if (config.get('autoScan', true)) {
            provider.analyzeCurrentFile();
        }
    });
    context.subscriptions.push(disposable);
}

function deactivate() { }

module.exports = { activate, deactivate };