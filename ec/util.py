import os, sys
import subprocess
import signal
import time
import logging
from datetime import datetime
import shutil
import pickle

### From CONFINE paper, with slight modifications
### https://github.com/shamedgh/confine


def pkillProcess(pid, exeName):
    os.kill(pid, signal.SIGINT)
    exeCmd = "pkill " + exeName
    (returncode, out, err) = runCommand(exeCmd)
    if ( returncode != 0 ):
        print("pkillProcess error: " + err)
        return False
    return True


def runCommand(cmd, output='Pipe'):
    if output == None:
        proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elif output == 'Pipe':
        proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    elif output == 'stdout':
        proc = subprocess.Popen(cmd, shell=True)
    else:
        with open(output, 'w') as fd:
            proc = subprocess.Popen(cmd, shell=True, stdout=fd, stderr=fd)

    #proc.wait()
    (out, err) = proc.communicate()
    outStr = ""
    errStr = ""
    if output == 'Pipe':
        outStr = str(out.decode("utf-8"))
        errStr = str(err.decode("utf-8"))
    return (proc.returncode, outStr, errStr)


def runCommandWithoutWait(cmd):
    proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return proc
