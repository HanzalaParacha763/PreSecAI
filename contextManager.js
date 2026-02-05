const vscode = require('vscode');

class ContextManager {
    constructor() {
        this.currentContext = {
            sprint: '',
            task: '',
            summary: '',
            priority: 'Medium',
            assignee: '',
            status: '',
            source: 'manual',
            tags: [],
            estimatedTime: '',
            dueDate: '',
            riskLevel: 'Medium'
        };
        
        this.contextHistory = [];
        this.maxHistory = 10;
    }

    /**
     * Extract context from user input using pattern matching and AI-like logic
     */
    async extractContextFromText(text) {
        console.log('Extracting context from text:', text.substring(0, 100) + '...');
        
        const context = {
            sprint: this.extractSprint(text),
            task: this.extractTask(text),
            summary: this.extractSummary(text),
            priority: this.extractPriority(text),
            assignee: this.extractAssignee(text),
            status: this.extractStatus(text),
            source: 'manual',
            tags: this.extractTags(text),
            estimatedTime: this.extractTimeEstimate(text),
            dueDate: this.extractDueDate(text),
            riskLevel: this.extractRiskLevel(text),
            timestamp: new Date().toISOString()
        };

        // Save to history
        this.saveToHistory(context);
        
        return context;
    }

    extractSprint(text) {
        const patterns = [
            /sprint\s*(\d+)/i,
            /SPRINT\s*(\d+)/i,
            /sprint:\s*([^\n]+)/i,
            /in\s+sprint\s+([^\n,.]+)/i,
            /\[sprint\s*(\d+)\]/i,
            /sprint\s*#\s*(\d+)/i
        ];
        
        for (const pattern of patterns) {
            const match = text.match(pattern);
            if (match) {
                return `Sprint ${match[1]}`.trim();
            }
        }
        
        // Look for sprint in common formats
        if (text.includes('sprint')) {
            const lines = text.split('\n');
            for (const line of lines) {
                if (line.toLowerCase().includes('sprint')) {
                    return line.trim();
                }
            }
        }
        
        return 'Current Sprint';
    }

    extractTask(text) {
        // Extract JIRA/issue ticket
        const ticketPattern = /([A-Z]+-\d+)/;
        const ticketMatch = text.match(ticketPattern);
        if (ticketMatch) {
            return `Ticket ${ticketMatch[1]}`;
        }
        
        // Extract task from first line or special markers
        const lines = text.split('\n');
        const firstLine = lines[0].trim();
        
        if (firstLine.length > 0) {
            // Remove common prefixes
            const cleanLine = firstLine
                .replace(/^(task|feature|bug|fix|chore):\s*/i, '')
                .replace(/^[-*]\s*/, '')
                .trim();
                
            if (cleanLine.length > 0 && cleanLine.length < 100) {
                return cleanLine;
            }
        }
        
        // Look for task in brackets or quotes
        const bracketPattern = /\[([^\]]+)\]/;
        const bracketMatch = text.match(bracketPattern);
        if (bracketMatch) {
            return bracketMatch[1].trim();
        }
        
        return 'Development Task';
    }

    extractSummary(text) {
        // Take first meaningful paragraph (not too short, not too long)
        const paragraphs = text.split('\n\n');
        
        for (const paragraph of paragraphs) {
            const cleanPara = paragraph.trim();
            if (cleanPara.length >= 20 && cleanPara.length <= 300) {
                return cleanPara;
            }
        }
        
        // If no good paragraph, use first 200 chars of the text
        return text.substring(0, 200).trim() + (text.length > 200 ? '...' : '');
    }

    extractPriority(text) {
        const priorityMap = {
            'critical': 'Critical',
            'high': 'High', 
            'medium': 'Medium',
            'low': 'Low',
            'urgent': 'High',
            'blocker': 'Critical',
            'p0': 'Critical',
            'p1': 'High',
            'p2': 'Medium',
            'p3': 'Low'
        };
        
        const textLower = text.toLowerCase();
        
        for (const [keyword, priority] of Object.entries(priorityMap)) {
            if (textLower.includes(keyword)) {
                return priority;
            }
        }
        
        // Check for priority: format
        const priorityPattern = /priority:\s*(\w+)/i;
        const match = text.match(priorityPattern);
        if (match) {
            const matchedPriority = match[1].toLowerCase();
            return priorityMap[matchedPriority] || 'Medium';
        }
        
        return 'Medium';
    }

    extractAssignee(text) {
        // Look for @mentions
        const mentionPattern = /@(\w+)/;
        const mentionMatch = text.match(mentionPattern);
        if (mentionMatch) {
            return mentionMatch[1];
        }
        
        // Look for assignee: format
        const assigneePattern = /assign(?:ee|ed to)?:\s*(\w+)/i;
        const assigneeMatch = text.match(assigneePattern);
        if (assigneeMatch) {
            return assigneeMatch[1];
        }
        
        // Try to get from git config
        try {
            const gitExtension = vscode.extensions.getExtension('vscode.git');
            if (gitExtension) {
                const git = gitExtension.exports.getAPI(1);
                if (git && git.repositories && git.repositories[0]) {
                    return git.repositories[0].state.HEAD.name || 'Developer';
                }
            }
        } catch (error) {
            // Fall through
        }
        
        return 'Developer';
    }

    extractStatus(text) {
        const statusMap = {
            'todo': 'To Do',
            'in progress': 'In Progress',
            'in-progress': 'In Progress',
            'done': 'Done',
            'completed': 'Done',
            'review': 'Review',
            'testing': 'Testing',
            'blocked': 'Blocked'
        };
        
        const textLower = text.toLowerCase();
        
        for (const [keyword, status] of Object.entries(statusMap)) {
            if (textLower.includes(keyword)) {
                return status;
            }
        }
        
        // Check for status: format
        const statusPattern = /status:\s*([^\n,]+)/i;
        const match = text.match(statusPattern);
        if (match) {
            const matchedStatus = match[1].toLowerCase();
            return statusMap[matchedStatus] || 'To Do';
        }
        
        return 'To Do';
    }

    extractTags(text) {
        const tags = [];
        
        // Look for #tags
        const hashTags = text.match(/#(\w+)/g);
        if (hashTags) {
            tags.push(...hashTags.map(tag => tag.substring(1)));
        }
        
        // Common security-related tags
        const securityKeywords = ['security', 'vulnerability', 'fix', 'patch', 'authentication', 
                                 'authorization', 'xss', 'sqli', 'csrf', 'injection', 'session'];
        
        const textLower = text.toLowerCase();
        securityKeywords.forEach(keyword => {
            if (textLower.includes(keyword)) {
                tags.push(keyword);
            }
        });
        
        return [...new Set(tags)]; // Remove duplicates
    }

    extractTimeEstimate(text) {
        const patterns = [
            /(\d+)\s*(?:hour|hr)s?/i,
            /(\d+)\s*days?/i,
            /estimate:\s*(\d+)/i,
            /ETA:\s*(\d+)/i
        ];
        
        for (const pattern of patterns) {
            const match = text.match(pattern);
            if (match) {
                return `${match[1]} hours`;
            }
        }
        
        return 'Unknown';
    }

    extractDueDate(text) {
        const datePatterns = [
            /due:\s*(\d{4}-\d{2}-\d{2})/i,
            /deadline:\s*(\d{4}-\d{2}-\d{2})/i,
            /by\s+(\d{4}-\d{2}-\d{2})/i,
            /(\d{2}\/\d{2}\/\d{4})/,
            /(\d{4}-\d{2}-\d{2})/
        ];
        
        for (const pattern of datePatterns) {
            const match = text.match(pattern);
            if (match) {
                return match[1];
            }
        }
        
        return '';
    }

    extractRiskLevel(text) {
        const riskKeywords = {
            'critical': 'Critical',
            'high risk': 'High',
            'medium risk': 'Medium',
            'low risk': 'Low',
            'severe': 'High',
            'major': 'High',
            'minor': 'Low'
        };
        
        const textLower = text.toLowerCase();
        
        for (const [keyword, risk] of Object.entries(riskKeywords)) {
            if (textLower.includes(keyword)) {
                return risk;
            }
        }
        
        return 'Medium';
    }

    saveToHistory(context) {
        this.contextHistory.unshift(context);
        if (this.contextHistory.length > this.maxHistory) {
            this.contextHistory.pop();
        }
        
        // Update current context
        this.currentContext = context;
    }

    getHistory() {
        return [...this.contextHistory];
    }

    getCurrentContext() {
        return { ...this.currentContext };
    }

    async autoDetectContext() {
        const sources = [];
        
        // Try to get context from active editor
        const editor = vscode.window.activeTextEditor;
        if (editor) {
            // 1. From file name
            const fileName = editor.document.fileName.split('/').pop();
            sources.push(`File: ${fileName}`);
            
            // 2. From TODO comments
            const todos = await this.extractTodosFromFile(editor.document);
            if (todos.length > 0) {
                sources.push(`TODO: ${todos[0]}`);
            }
        }
        
        // 3. From git
        const gitContext = await this.getGitContext();
        if (gitContext) {
            sources.push(gitContext);
        }
        
        // Combine all sources into a context
        if (sources.length > 0) {
            const combinedText = sources.join('\n');
            return await this.extractContextFromText(combinedText);
        }
        
        return this.currentContext;
    }

    async extractTodosFromFile(document) {
        const text = document.getText();
        const todoRegex = /\/\/\s*TODO:\s*(.+?)(?:\n|$)/gi;
        const matches = [...text.matchAll(todoRegex)];
        return matches.map(match => match[1].trim());
    }

    async getGitContext() {
        try {
            const gitExtension = vscode.extensions.getExtension('vscode.git');
            if (!gitExtension) return null;
            
            const git = gitExtension.exports.getAPI(1);
            const repo = git.repositories[0];
            if (!repo) return null;
            
            const branchName = repo.state.HEAD.name;
            const commits = await repo.log({ maxEntries: 1 });
            const lastCommit = commits.length > 0 ? commits[0].message : '';
            
            return `Git branch: ${branchName}\nLast commit: ${lastCommit}`;
        } catch (error) {
            return null;
        }
    }

    /**
     * Generate a smart summary based on extracted context
     */
    generateSmartSummary(context) {
        const parts = [];
        
        if (context.task && context.task !== 'Development Task') {
            parts.push(`Task: ${context.task}`);
        }
        
        if (context.sprint && context.sprint !== 'Current Sprint') {
            parts.push(`Sprint: ${context.sprint}`);
        }
        
        if (context.priority && context.priority !== 'Medium') {
            parts.push(`Priority: ${context.priority}`);
        }
        
        if (context.riskLevel && context.riskLevel !== 'Medium') {
            parts.push(`Risk Level: ${context.riskLevel}`);
        }
        
        if (context.tags && context.tags.length > 0) {
            parts.push(`Tags: ${context.tags.join(', ')}`);
        }
        
        const summary = parts.length > 0 
            ? parts.join(' | ')
            : 'Working on development tasks';
            
        return {
            ...context,
            smartSummary: summary
        };
    }
}

module.exports = ContextManager;