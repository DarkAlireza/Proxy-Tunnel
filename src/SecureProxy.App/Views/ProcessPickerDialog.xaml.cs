using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using SecureProxy.Core.Interception;
using SecureProxy.Core.Models;

namespace SecureProxy.App.Views;

public partial class ProcessPickerDialog : Window
{
    private readonly ProcessTracker _tracker;
    private IReadOnlyList<RunningProcessInfo> _allProcesses = [];

    public RunningProcessInfo? SelectedProcess { get; private set; }
    public bool MatchByExecutable => MatchByExeBox.IsChecked == true;

    public ProcessPickerDialog(ProcessTracker tracker)
    {
        InitializeComponent();
        _tracker = tracker;
        LoadProcesses();
    }

    private void LoadProcesses()
    {
        _allProcesses = _tracker.GetRunningProcesses();
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        var q = SearchBox.Text.Trim();
        if (string.IsNullOrEmpty(q))
        {
            ProcessGrid.ItemsSource = _allProcesses;
            return;
        }

        ProcessGrid.ItemsSource = _allProcesses.Where(p =>
            p.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            p.ProcessId.ToString().Contains(q, StringComparison.OrdinalIgnoreCase) ||
            (p.WindowTitle?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false) ||
            (p.ExecutablePath?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)).ToList();
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();
    private void Refresh_Click(object sender, RoutedEventArgs e) => LoadProcesses();

    private void ProcessGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (ProcessGrid.SelectedItem is RunningProcessInfo)
            ConfirmSelection();
    }

    private void Select_Click(object sender, RoutedEventArgs e) => ConfirmSelection();

    private void ConfirmSelection()
    {
        if (ProcessGrid.SelectedItem is not RunningProcessInfo proc)
        {
            System.Windows.MessageBox.Show("Select a running process first.", "Process Picker", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        SelectedProcess = proc;
        DialogResult = true;
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
