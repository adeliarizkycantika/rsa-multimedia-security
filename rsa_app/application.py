"""One application controller; workspaces are independent modules."""
from tkinter import messagebox
from .dashboard import Dashboard, BASE
from .text_workspace import TextWorkspace
from .image_workspace import ImageWorkspace
from .audio_workspace import AudioWorkspace
from .file_workspace import FileWorkspace
from .visualization import VisualizationWorkspace
from .performance import PerformanceWorkspace
from .security import SecurityWorkspace
from .report import ReportWorkspace

class Application(Dashboard):
    def __init__(self, root):
        self.workspaces = {}
        self.security_rows = []
        (BASE / 'reports').mkdir(exist_ok=True)
        super().__init__(root)
        root.title('RSA Multimedia Security | V6.0 Final')
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.log('INFO', 'V6.0: seluruh workspace, analisis dan laporan tersedia.')

    def open_workspace(self, key, factory):
        item = self.workspaces.get(key)
        if item is not None and item.window.winfo_exists():
            item.window.lift()
            item.window.focus_set()
        else:
            item = factory()
            self.workspaces[key] = item
        return item

    def text_encryption(self):
        return self.open_workspace('Teks langsung', lambda: TextWorkspace(self))

    def encryption(self, category):
        factories = {'Gambar': lambda: ImageWorkspace(self),
                     'Audio': lambda: AudioWorkspace(self),
                     'Dokumen': lambda: FileWorkspace(self, 'Dokumen'),
                     'Video': lambda: FileWorkspace(self, 'Video')}
        if category in factories:
            return self.open_workspace(category, factories[category])
        return super().encryption(category)

    def open_visualization(self):
        return self.open_workspace('Visualisasi', lambda: VisualizationWorkspace(self))

    def open_performance(self):
        return self.open_workspace('Performa', lambda: PerformanceWorkspace(self))

    def open_security(self):
        return self.open_workspace('Keamanan', lambda: SecurityWorkspace(self))

    def open_report(self):
        return self.open_workspace('Laporan', lambda: ReportWorkspace(self))

    def close(self):
        if any(getattr(w, 'running', False) for w in self.workspaces.values() if w.window.winfo_exists()):
            messagebox.showinfo('Pengujian masih berjalan', 'Selesaikan atau hentikan benchmark sebelum menutup aplikasi.', parent=self.root)
            return
        audio = self.workspaces.get('Audio')
        if audio is not None and audio.window.winfo_exists():
            audio.stop()
        self.root.destroy()
