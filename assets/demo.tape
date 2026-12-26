# Records assets/demo.gif with https://github.com/charmbracelet/vhs
# Run in examples/shop, with the released version of ilves installed: vhs ../../assets/demo.tape
Output ../../assets/demo.gif
Set Shell bash
Set FontSize 18
Set Width 1300
Set Height 660
Set Padding 24
Set TypingSpeed 60ms

# Long lines are wrapped between words. The output is not changed in any other way.
Hide
Type "ilves() { command ilves $@ | fold -s -w 111; }; clear"
Enter
Sleep 500ms
Show

Type "ilves scan ."
Sleep 300ms
Enter
Sleep 6s
Hide
Type "clear"
Enter
Sleep 300ms
Show
Type "ilves recipe java-sign"
Sleep 300ms
Enter
Sleep 6s
