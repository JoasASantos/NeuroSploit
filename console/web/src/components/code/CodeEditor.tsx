/**
 * Monaco (the VS Code editor), bundled locally — no CDN — and loaded lazily only when the Code tab opens.
 */
import * as monaco from 'monaco-editor';
import Editor, { DiffEditor, loader, type OnMount } from '@monaco-editor/react';
import EditorWorker from 'monaco-editor/editor/editor.worker?worker';
import JsonWorker from 'monaco-editor/language/json/json.worker?worker';
import CssWorker from 'monaco-editor/language/css/css.worker?worker';
import HtmlWorker from 'monaco-editor/language/html/html.worker?worker';
import TsWorker from 'monaco-editor/language/typescript/ts.worker?worker';
import { useEffect, useRef } from 'react';

(self as any).MonacoEnvironment = {
  getWorker(_: string, label: string) {
    if (label === 'json') return new JsonWorker();
    if (label === 'css' || label === 'scss' || label === 'less') return new CssWorker();
    if (label === 'html' || label === 'handlebars' || label === 'razor') return new HtmlWorker();
    if (label === 'typescript' || label === 'javascript') return new TsWorker();
    return new EditorWorker();
  },
};
loader.config({ monaco });

monaco.editor.defineTheme('neurosploit', {
  base: 'vs-dark',
  inherit: true,
  rules: [
    { token: 'comment', foreground: '6b6b75', fontStyle: 'italic' },
    { token: 'keyword', foreground: 'c4b1ff' },
    { token: 'string', foreground: '9fe3b4' },
    { token: 'number', foreground: 'ffb38a' },
    { token: 'type', foreground: '7cc7ff' },
    { token: 'tag', foreground: 'c4b1ff' },
    { token: 'attribute.name', foreground: '7cc7ff' },
    { token: 'attribute.value', foreground: '9fe3b4' },
  ],
  colors: {
    'editor.background': '#0e0e10',
    'editor.foreground': '#e4e4ea',
    'editorLineNumber.foreground': '#45454d',
    'editorLineNumber.activeForeground': '#b6b6bf',
    'editor.lineHighlightBackground': '#ffffff07',
    'editor.selectionBackground': '#b79cff38',
    'editor.inactiveSelectionBackground': '#b79cff1c',
    'editorCursor.foreground': '#b79cff',
    'editorIndentGuide.background1': '#ffffff0a',
    'editorIndentGuide.activeBackground1': '#ffffff1f',
    'editorWidget.background': '#161618',
    'editorWidget.border': '#ffffff14',
    'scrollbarSlider.background': '#ffffff12',
    'scrollbarSlider.hoverBackground': '#ffffff20',
    'minimap.background': '#0e0e10',
  },
});
// Generated snippets are often partial projects: don't flood them with "cannot find module" squiggles.
const tsApi: any = (monaco as any).typescript ?? (monaco.languages as any).typescript;
if (tsApi?.typescriptDefaults) {
  tsApi.typescriptDefaults.setDiagnosticsOptions({ noSemanticValidation: true, noSyntaxValidation: false });
  tsApi.javascriptDefaults.setDiagnosticsOptions({ noSemanticValidation: true, noSyntaxValidation: false });
  tsApi.typescriptDefaults.setCompilerOptions({ jsx: tsApi.JsxEmit?.Preserve ?? 1, allowNonTsExtensions: true, target: tsApi.ScriptTarget?.ESNext ?? 99 });
}

export default function CodeEditor({
  path,
  language,
  value,
  readOnly,
  onChange,
  onSave,
  onCursor,
  onSelect,
}: {
  path: string;
  language: string;
  value: string;
  readOnly?: boolean;
  onChange: (v: string) => void;
  onSave: () => void;
  onCursor?: (line: number, col: number) => void;
  onSelect?: (sel: { start: number; end: number }) => void;
}) {
  const saveRef = useRef(onSave);
  saveRef.current = onSave;
  const edRef = useRef<monaco.editor.IStandaloneCodeEditor | null>(null);

  const mount: OnMount = (ed) => {
    edRef.current = ed;
    ed.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS, () => saveRef.current());
    ed.onDidChangeCursorSelection((e) => {
      const m = ed.getModel();
      // Offsets as in the text we hold (always \n line ends).
      const at = (l: number, c: number) => m!.getValueInRange({ startLineNumber: 1, startColumn: 1, endLineNumber: l, endColumn: c }, monaco.editor.EndOfLinePreference.LF).length;
      if (m) onSelect?.({ start: at(e.selection.startLineNumber, e.selection.startColumn), end: at(e.selection.endLineNumber, e.selection.endColumn) });
    });
    ed.onDidChangeCursorPosition((e) => onCursor?.(e.position.lineNumber, e.position.column));
  };

  // Follow the stream: while the agent is still writing a read-only file, keep the newest lines in view.
  useEffect(() => {
    const ed = edRef.current;
    if (ed && readOnly) ed.revealLine(ed.getModel()?.getLineCount() || 1);
  }, [value, readOnly]);

  return (
    <Editor
      path={path}
      language={language}
      value={value}
      theme="neurosploit"
      onMount={mount}
      onChange={(v) => onChange(v ?? '')}
      loading={<div className="text-[12px] text-ink-400">Loading editor…</div>}
      options={{
        readOnly,
        fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
        fontSize: 12.5,
        lineHeight: 20,
        minimap: { enabled: true, scale: 1, renderCharacters: false },
        scrollBeyondLastLine: false,
        smoothScrolling: true,
        cursorBlinking: 'smooth',
        cursorSmoothCaretAnimation: 'on',
        renderLineHighlight: 'all',
        padding: { top: 10, bottom: 10 },
        tabSize: 2,
        wordWrap: 'off',
        automaticLayout: true,
        bracketPairColorization: { enabled: true },
        guides: { bracketPairs: 'active', indentation: true },
        stickyScroll: { enabled: true },
        scrollbar: { verticalScrollbarSize: 10, horizontalScrollbarSize: 10 },
      }}
    />
  );
}

/** Side-by-side comparison of a file before and after a patch run (read-only). */
export function CodeDiff({ path, language, original, modified }: { path: string; language: string; original: string; modified: string }) {
  return (
    <DiffEditor
      originalModelPath={`${path}?before`}
      modifiedModelPath={`${path}?after`}
      language={language}
      original={original}
      modified={modified}
      // Switching files swaps models; let Monaco keep them (the Code tab owns their lifetime) to avoid a dispose race.
      keepCurrentOriginalModel
      keepCurrentModifiedModel
      theme="neurosploit"
      loading={<div className="text-[12px] text-ink-400">Loading diff…</div>}
      options={{
        readOnly: true,
        originalEditable: false,
        renderSideBySide: true,
        useInlineViewWhenSpaceIsLimited: true,
        hideUnchangedRegions: { enabled: true, contextLineCount: 4, minimumLineCount: 6 },
        fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
        fontSize: 12.5,
        lineHeight: 20,
        minimap: { enabled: false },
        scrollBeyondLastLine: false,
        renderOverviewRuler: true,
        automaticLayout: true,
        padding: { top: 10, bottom: 10 },
        scrollbar: { verticalScrollbarSize: 10, horizontalScrollbarSize: 10 },
      }}
    />
  );
}
