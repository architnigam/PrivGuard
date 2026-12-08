# Disposable Ubuntu lab. Run `vagrant up`, then inspect build/vm-acceptance/reports.
Vagrant.configure("2") do |config|
  config.vm.box = "bento/ubuntu-24.04"
  config.vm.provider "virtualbox" do |vb|
    vb.memory = 2048
    vb.cpus = 2
  end
  config.vm.provision "shell", inline: <<-SHELL
    set -eu
    apt-get update -qq
    apt-get install -y python3 python3-yaml strace apparmor apparmor-utils
    systemctl start apparmor
    cd /vagrant
    python3 -m unittest discover -s tests -v
    sudo -u vagrant python3 -m privacydiff acceptance --directory build/vm-acceptance --apparmor
  SHELL
end
