const { execFile } = require('child_process');

function runPangolin(args) {
  return new Promise((resolve, reject) => {
    execFile('pangolin', args, (err, stdout) => {
      if (err) reject(err);
      else resolve(stdout.trim());
    });
  });
}

function activate(context) {
  const vscode = require('vscode');

  const insertFromCli = async (args) => {
    try {
      const val = await runPangolin(args);
      const editor = vscode.window.activeTextEditor;
      if (editor) {
        editor.edit((eb) => eb.insert(editor.selection.active, val));
      } else {
        await vscode.env.clipboard.writeText(val);
        vscode.window.showInformationMessage('Pangolin: copied to clipboard.');
      }
    } catch (err) {
      vscode.window.showErrorMessage(`Pangolin CLI error: ${err.message}`);
    }
  };

  context.subscriptions.push(
    vscode.commands.registerCommand('pangolin.generatePassword', () => insertFromCli(['gen', '24'])),
    vscode.commands.registerCommand('pangolin.generatePassphrase', () => insertFromCli(['passphrase', '5']))
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
