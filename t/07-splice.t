use FindBin;
use lib "$FindBin::Bin/lib";
use Test2AndUtils;
use Crypt::SecretBuffer qw( secret );

# Regression: methods which modify a buffer read freed (or already-overwritten) memory when
# one of the arguments was that same buffer, or a Span of it.

sub content { $_[0]->unmask_to(sub { $_[0] }) }

# 64 bytes, so that appending to itself must reallocate the buffer
my $orig= join '', map chr(65 + $_ % 26), 0..63;

subtest append_self => sub {
   my $buf= secret($orig);
   $buf->append($buf);
   is( content($buf), $orig x 2, 'append(self)' );

   $buf= secret($orig);
   $buf->append($buf->span(0, 3), '-', $buf);
   is( content($buf), $orig . 'ABC-' . $orig, 'append(span of self, str, self)' );
};

subtest assign_self => sub {
   my $buf= secret($orig);
   $buf->assign($buf);
   is( content($buf), $orig, 'assign(self)' );

   $buf= secret($orig);
   $buf->assign('xyz', $buf);
   is( content($buf), 'xyz' . $orig, 'assign(str, self)' );

   $buf= secret($orig);
   $buf->assign($buf->span(10, 3), $buf->span(0, 3));
   is( content($buf), 'KLMABC', 'assign(span of self, span of self)' );
};

subtest splice_self => sub {
   my $buf= secret($orig);
   $buf->splice(0, 0, $buf);
   is( content($buf), $orig x 2, 'splice(0, 0, self)' );

   $buf= secret($orig);
   $buf->splice(1, 2, $buf->span(4, 5));
   is( content($buf), 'A' . 'EFGHI' . substr($orig, 3), 'splice with span of self' );

   $buf= secret($orig);
   $buf->substr(0, 1, $buf->span(-2));
   is( content($buf), 'KL' . substr($orig, 1), 'substr replacement from span of self' );
};

subtest append_lenprefixed_self => sub {
   my $buf= secret($orig);
   my $expected= $orig . pack('w/a*', $orig) . pack('w/a*', $orig);
   $buf->append_lenprefixed($buf, $buf);
   ok( content($buf) eq $expected, 'append_lenprefixed(self, self)' )
      or note escape_nonprintable(content($buf));
};

# Ensure that arguments with "get" magic, like substr() results or tied scalars,
# get fetched properly.
subtest append_scalar_get_magic => sub {
   my $str= 'abcdef';
   my $buf= secret;
   $buf->append(substr($str, 1, 3));
   is( content($buf), 'bcd', 'append(substr(...))' );
   is( $buf->memcmp(substr($str, 1, 3)), 0, 'memcmp(substr(...))' );
   $buf->append(\substr($str, 4));
   is( content($buf), 'bcdef', 'append(\substr(...))' );

   { package Local::TiedScalar;
     sub TIESCALAR { my ($class, $val)= @_; bless \$val, $class }
     sub FETCH { ${$_[0]} }
   }
   tie my $tied, 'Local::TiedScalar', 'xyz';
   $buf= secret;
   $buf->append($tied);
   is( content($buf), 'xyz', 'append(tied scalar)' );
   $buf->splice(0, 1, $tied);
   is( content($buf), 'xyzyz', 'splice with tied scalar' );
};

done_testing;
