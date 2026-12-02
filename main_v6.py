"""Run with: python main_v6.py"""
import tkinter as tk
from rsa_app.application import Application

def main():
    root = tk.Tk()
    Application(root)
    root.mainloop()

if __name__ == '__main__':
    main()
