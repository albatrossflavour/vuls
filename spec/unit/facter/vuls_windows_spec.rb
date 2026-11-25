# frozen_string_literal: true

require 'spec_helper'

describe 'vuls_windows fact' do
  let(:powershell) { %r{\A"C:\\Windows\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe" -NoProfile -NonInteractive -Command } }

  before(:each) do
    Facter.clear
    allow(Facter.fact(:kernel)).to receive(:value).and_return('windows')
    allow(ENV).to receive(:fetch).and_call_original
    allow(ENV).to receive(:fetch).with('SystemRoot', 'C:\\Windows').and_return('C:\\Windows')
    allow(Facter::Core::Execution).to receive(:execute).and_return("UBR=5622\nHF=KB5012170\n")
  end

  after(:each) { Facter.clear }

  it 'reads the UBR and hotfixes' do
    expect(Facter.fact(:vuls_windows).value).to eq('ubr' => '5622', 'hotfixes' => ['KB5012170'])
  end

  # pe_patch runs `puppet facts upload` from an exec whose path holds only
  # Unix directories, so a bare powershell.exe isn't found there and the fact
  # silently drops out of PuppetDB until the next agent run.
  it 'calls PowerShell by its full path under SystemRoot' do
    expect(Facter::Core::Execution).to receive(:execute).with(powershell, on_fail: nil)
    Facter.fact(:vuls_windows).value
  end

  it 'publishes nothing when PowerShell fails' do
    allow(Facter::Core::Execution).to receive(:execute).and_return(nil)
    expect(Facter.fact(:vuls_windows).value).to be_nil
  end
end
