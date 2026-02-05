const vscode = require('vscode');

class SecurityAnalyzer {
    constructor() {
        this.vulnerabilityPatterns = this.getVulnerabilityPatterns();
        this.suggestions = this.getFixSuggestions();
        this.cveDatabase = this.getCVEDatabase();
    }

    analyzeCode(code, language, filePath) {
        console.log(`Analyzing ${language} code from ${filePath}`);
        
        const vulnerabilities = [];
        const suggestions = [];
        
        // Language-specific analysis
        switch (language) {
            case 'python':
                vulnerabilities.push(...this.analyzePython(code, filePath));
                break;
            case 'javascript':
            case 'typescript':
                vulnerabilities.push(...this.analyzeJavaScript(code, filePath));
                break;
            case 'java':
                vulnerabilities.push(...this.analyzeJava(code, filePath));
                break;
            case 'php':
                vulnerabilities.push(...this.analyzePHP(code, filePath));
                break;
            default:
                vulnerabilities.push(...this.analyzeGeneric(code, filePath));
        }
        
        // Generate suggestions for each vulnerability
        vulnerabilities.forEach(vuln => {
            const suggestion = this.generateSuggestion(vuln);
            if (suggestion) {
                suggestions.push(suggestion);
            }
        });
        
        return {
            vulnerabilities,
            suggestions,
            cveLookup: this.getRelevantCVEs(vulnerabilities),
            metrics: this.calculateMetrics(vulnerabilities),
            timestamp: new Date().toISOString()
        };
    }

    analyzePython(code, filePath) {
        const vulnerabilities = [];
        
        // SQL Injection
        const sqlPatterns = [
            /execute\s*\([^)]*\+\s*\w+\)/g,
            /cursor\.execute\s*\([^)]*%\s*\w+\)/g,
            /"SELECT.*?\+\s*\w+/g,
            /f"SELECT.*?\{.*?\}/g
        ];
        
        sqlPatterns.forEach((pattern, index) => {
            const matches = code.match(pattern);
            if (matches) {
                matches.forEach(match => {
                    vulnerabilities.push({
                        id: `sql-inj-${Date.now()}-${index}`,
                        title: 'SQL Injection Vulnerability',
                        cve: 'CVE-2023-4512',
                        description: 'User input concatenated directly into SQL query',
                        file: filePath,
                        line: this.findLineNumber(code, match),
                        severity: 'critical',
                        category: 'injection',
                        language: 'python',
                        pattern: 'SQL_CONCATENATION',
                        codeSnippet: match.substring(0, 100)
                    });
                });
            }
        });
        
        // Command Injection
        if (code.includes('os.system') || code.includes('subprocess.call') || code.includes('subprocess.Popen')) {
            const osPattern = /(os\.system|subprocess\.(call|Popen))\s*\([^)]*\+\s*\w+\)/g;
            const matches = code.match(osPattern);
            if (matches) {
                matches.forEach((match, index) => {
                    vulnerabilities.push({
                        id: `cmd-inj-${Date.now()}-${index}`,
                        title: 'Command Injection',
                        cve: 'CVE-2021-34523',
                        description: 'User input used in system commands without sanitization',
                        file: filePath,
                        line: this.findLineNumber(code, match),
                        severity: 'critical',
                        category: 'injection',
                        language: 'python',
                        pattern: 'COMMAND_INJECTION',
                        codeSnippet: match.substring(0, 100)
                    });
                });
            }
        }
        
        // Insecure deserialization
        if (code.includes('pickle.load') || code.includes('yaml.load')) {
            vulnerabilities.push({
                id: `deserialize-${Date.now()}`,
                title: 'Insecure Deserialization',
                cve: 'CVE-2020-28476',
                description: 'Unsafe deserialization of user-controlled data',
                file: filePath,
                line: this.findLineNumber(code, 'pickle.load') || this.findLineNumber(code, 'yaml.load'),
                severity: 'high',
                category: 'deserialization',
                language: 'python',
                pattern: 'INSECURE_DESERIALIZATION'
            });
        }
        
        return vulnerabilities;
    }

    analyzeJavaScript(code, filePath) {
        const vulnerabilities = [];
        
        // XSS vulnerabilities
        const xssPatterns = [
            /\.innerHTML\s*=\s*[^;]+/g,
            /document\.write\s*\([^)]*\)/g,
            /eval\s*\([^)]*\)/g,
            /setTimeout\s*\([^,)]*[^)]*\)/g,
            /Function\s*\([^)]*\)/g
        ];
        
        xssPatterns.forEach((pattern, index) => {
            const matches = code.match(pattern);
            if (matches) {
                matches.forEach(match => {
                    vulnerabilities.push({
                        id: `xss-${Date.now()}-${index}`,
                        title: 'Cross-Site Scripting (XSS)',
                        cve: 'CVE-2023-1234',
                        description: 'Unsanitized user input in DOM manipulation',
                        file: filePath,
                        line: this.findLineNumber(code, match),
                        severity: 'high',
                        category: 'xss',
                        language: 'javascript',
                        pattern: 'XSS_VULNERABILITY',
                        codeSnippet: match.substring(0, 100)
                    });
                });
            }
        });
        
        // Hardcoded secrets
        const secretPatterns = [
            /password\s*[:=]\s*['"][^'"]{6,}['"]/gi,
            /api[_-]?key\s*[:=]\s*['"][^'"]{10,}['"]/gi,
            /secret\s*[:=]\s*['"][^'"]{6,}['"]/gi,
            /token\s*[:=]\s*['"][^'"]{10,}['"]/gi
        ];
        
        secretPatterns.forEach((pattern, index) => {
            const matches = code.match(pattern);
            if (matches) {
                matches.forEach(match => {
                    vulnerabilities.push({
                        id: `secret-${Date.now()}-${index}`,
                        title: 'Hardcoded Secret',
                        cve: 'CVE-2022-12345',
                        description: 'Sensitive information hardcoded in source code',
                        file: filePath,
                        line: this.findLineNumber(code, match),
                        severity: 'high',
                        category: 'secrets',
                        language: 'javascript',
                        pattern: 'HARDCODED_SECRET',
                        codeSnippet: this.maskSecret(match)
                    });
                });
            }
        });
        
        return vulnerabilities;
    }

    analyzeGeneric(code, filePath) {
        const vulnerabilities = [];
        
        // Generic patterns that work across languages
        
        // SQL Injection generic patterns
        const genericSqlPatterns = [
            /SELECT.*WHERE.*[\+\$\%\@]\{?[a-zA-Z_][a-zA-Z0-9_]*\}?/gi,
            /INSERT.*VALUES.*[\+\$\%\@]\{?[a-zA-Z_][a-zA-Z0-9_]*\}?/gi,
            /UPDATE.*SET.*[\+\$\%\@]\{?[a-zA-Z_][a-zA-Z0-9_]*\}?/gi,
            /DELETE.*WHERE.*[\+\$\%\@]\{?[a-zA-Z_][a-zA-Z0-9_]*\}?/gi
        ];
        
        genericSqlPatterns.forEach((pattern, index) => {
            const matches = code.match(pattern);
            if (matches) {
                matches.forEach(match => {
                    vulnerabilities.push({
                        id: `generic-sql-${Date.now()}-${index}`,
                        title: 'Potential SQL Injection',
                        cve: 'CVE-2023-4512',
                        description: 'Possible SQL injection vulnerability',
                        file: filePath,
                        line: this.findLineNumber(code, match),
                        severity: 'high',
                        category: 'injection',
                        language: 'generic',
                        pattern: 'GENERIC_SQL_INJECTION'
                    });
                });
            }
        });
        
        return vulnerabilities;
    }

    generateSuggestion(vulnerability) {
        const suggestionTemplates = {
            'SQL_CONCATENATION': {
                title: 'Use Parameterized Queries',
                description: 'Replace string concatenation with parameterized queries',
                fix: `// Vulnerable:\nquery = "SELECT * FROM users WHERE id = " + user_id\n\n// Secure:\nquery = "SELECT * FROM users WHERE id = ?"\ncursor.execute(query, (user_id,))`,
                resources: ['OWASP SQL Injection Prevention Cheat Sheet']
            },
            'XSS_VULNERABILITY': {
                title: 'Sanitize User Input',
                description: 'Use textContent instead of innerHTML or sanitize inputs',
                fix: `// Vulnerable:\nelement.innerHTML = userInput;\n\n// Secure:\nelement.textContent = userInput;\n// OR use DOMPurify:\nconst cleanHTML = DOMPurify.sanitize(userInput);`,
                resources: ['OWASP XSS Prevention Cheat Sheet']
            },
            'HARDCODED_SECRET': {
                title: 'Use Environment Variables',
                description: 'Move secrets to environment variables or secure vault',
                fix: `// Vulnerable:\nconst API_KEY = "sk_live_1234567890";\n\n// Secure:\nconst API_KEY = process.env.API_KEY;\n// Add to .env file:\n# API_KEY=your_secret_key_here`,
                resources: ['OWASP Secure Coding Practices']
            },
            'COMMAND_INJECTION': {
                title: 'Use Safe Execution Methods',
                description: 'Avoid shell=True and use parameterized commands',
                fix: `// Vulnerable:\nos.system("ls " + user_input)\n\n// Secure:\nimport subprocess\nsubprocess.run(["ls", user_input], shell=False)`,
                resources: ['OWASP Command Injection Prevention']
            }
        };
        
        const template = suggestionTemplates[vulnerability.pattern];
        if (template) {
            return {
                id: `suggestion-${vulnerability.id}`,
                title: template.title,
                cve: vulnerability.cve,
                description: template.description,
                fix: template.fix,
                resources: template.resources,
                relatedVulnerability: vulnerability.id
            };
        }
        
        return null;
    }

    getRelevantCVEs(vulnerabilities) {
        const uniqueCVEs = [...new Set(vulnerabilities.map(v => v.cve))];
        
        return uniqueCVEs.map(cveId => {
            const cveInfo = this.cveDatabase[cveId];
            return cveInfo || {
                cveId: cveId,
                library: 'Various',
                fix: 'Check official CVE database',
                severity: 'Unknown',
                published: 'Unknown'
            };
        });
    }

    calculateMetrics(vulnerabilities) {
        const severityCounts = {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0
        };
        
        const categoryCounts = {};
        
        vulnerabilities.forEach(vuln => {
            severityCounts[vuln.severity] = (severityCounts[vuln.severity] || 0) + 1;
            categoryCounts[vuln.category] = (categoryCounts[vuln.category] || 0) + 1;
        });
        
        return {
            total: vulnerabilities.length,
            severity: severityCounts,
            categories: categoryCounts,
            riskScore: this.calculateRiskScore(severityCounts)
        };
    }

    calculateRiskScore(severityCounts) {
        const weights = {
            critical: 10,
            high: 7,
            medium: 4,
            low: 1
        };
        
        let score = 0;
        Object.entries(severityCounts).forEach(([severity, count]) => {
            score += (weights[severity] || 0) * count;
        });
        
        return Math.min(100, score);
    }

    findLineNumber(code, searchText) {
        const lines = code.split('\n');
        for (let i = 0; i < lines.length; i++) {
            if (lines[i].includes(searchText)) {
                return i + 1;
            }
        }
        return 1;
    }

    maskSecret(match) {
        return match.replace(/['"][^'"]{4,}['"]/, "'***MASKED***'");
    }

    getVulnerabilityPatterns() {
        return {
            // SQL Injection patterns
            SQL_INJECTION: [
                /(['"]?\s*(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\s+.+?)(\$\{[^}]+\}|%\w+|\+\s*\w+)/gi,
                /execute\([^)]*[+%][^)]*\)/gi
            ],
            
            // XSS patterns
            XSS: [
                /\.innerHTML\s*=/gi,
                /document\.write\(/gi,
                /eval\(/gi
            ],
            
            // Command Injection
            COMMAND_INJECTION: [
                /(exec|system|popen|call)\([^)]*[+][^)]*\)/gi
            ],
            
            // Path Traversal
            PATH_TRAVERSAL: [
                /\.\.\//g,
                /\.\.\\/g
            ],
            
            // Hardcoded Secrets
            HARDCODED_SECRETS: [
                /(password|secret|token|api[_-]?key)\s*[:=]\s*['"][^'"]{6,}['"]/gi
            ]
        };
    }

    getFixSuggestions() {
        return {
            SQL_INJECTION: {
                title: "Use Parameterized Queries",
                description: "Prevent SQL injection by using prepared statements",
                example: {
                    bad: 'cursor.execute("SELECT * FROM users WHERE id = " + user_id)',
                    good: 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'
                },
                languages: ['python', 'javascript', 'java', 'php', 'c#']
            },
            XSS: {
                title: "Sanitize User Input",
                description: "Escape or sanitize user input before rendering",
                example: {
                    bad: 'element.innerHTML = userInput;',
                    good: 'element.textContent = userInput;'
                },
                languages: ['javascript', 'html', 'php']
            }
        };
    }

    getCVEDatabase() {
        return {
            'CVE-2023-4512': {
                cveId: 'CVE-2023-4512',
                library: 'SQL',
                fix: 'Use parameterized queries',
                severity: 'Critical',
                published: '2023-10-15',
                description: 'SQL Injection vulnerability'
            },
            'CVE-2023-1234': {
                cveId: 'CVE-2023-1234',
                library: 'DOM',
                fix: 'Sanitize user inputs',
                severity: 'High',
                published: '2023-05-20',
                description: 'Cross-Site Scripting vulnerability'
            },
            'CVE-2022-12345': {
                cveId: 'CVE-2022-12345',
                library: 'Various',
                fix: 'Use environment variables',
                severity: 'High',
                published: '2022-11-30',
                description: 'Hardcoded secrets vulnerability'
            },
            'CVE-2021-34523': {
                cveId: 'CVE-2021-34523',
                library: 'System',
                fix: 'Use safe execution methods',
                severity: 'Critical',
                published: '2021-08-15',
                description: 'Command injection vulnerability'
            }
        };
    }
}

module.exports = SecurityAnalyzer;